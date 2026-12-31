"""Whitelists (DESIGN.md §9): rules that suppress findings an operator has
reviewed and explained, with a reason, an owner and an expiry.

Files, in the tool's directory (layered, narrowest last):

    whitelist/global.yaml
    whitelist/groups/<group>.yaml
    whitelist/hosts/<host>.yaml

Each holds `profiles` (shipped rule sets to apply), `rules`, `maintenance` windows,
`accounts` (expected new accounts) and `disable` (switch off a rule from a wider layer, with a
reason). A suppressed finding
is kept, with the rule that suppressed it, and contributes nothing to the
score (checker/scoring.py).

Rules match typed fields only (the check, its variant, and the finding's
entities), never free text from the host. A rule matches a finding only
if it covers every entity of each kind it names, so one known file can't
vouch for a group that also holds an unknown one. Path patterns are
anchored, match only plain absolute paths, and are matched without
backtracking, so a name an intruder chose can neither widen a rule nor
stall the analysis. A process's own name (`program`) is something the
process chose, so it never makes a rule narrow on its own."""

from __future__ import annotations

import functools
import hashlib
import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from checker import attack
from checker.checks import load_checks
from checker.correlate import (
    EVENT_TYPES,
    MAX_WITHIN,
    WRITERS,
    cites_every_event,
    correlated,
    parse_duration,
)

PROFILES = Path(__file__).parent / "profiles"
_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
_PACK_PART = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")  # a pack's or detection's id
# Entity kinds matched exactly: Finding.entities are "<kind>:<value>".
EXACT_FIELDS = (
    "account", "group", "key", "module", "package", "program", "container", "image", "pack"
)  # fmt: skip
PATTERN_FIELDS = ("path", "exe")  # anchored patterns
# Fields that make a rule narrow. `program` is a process's own name, which
# it can set to anything (prctl), so it narrows nothing by itself.
NARROWING = ("account", "group", "key", "module", "package", "address", "path", "exe")
MAX_PATH = 4096


class WhitelistError(Exception):
    """A whitelist file is invalid; the message says which file and where."""


class Correlation(BaseModel):
    """`correlated_with`: every event the finding cites must have a partner
    (checker/correlate.py)."""

    model_config = ConfigDict(extra="forbid")

    event: str
    within: str
    direction: Literal["after", "before", "either"] = "after"
    same: list[Literal["account", "address"]] = ["account"]
    command: str | None = None  # the partner's command (sudo.command), * and ?

    @field_validator("event")
    @classmethod
    def _known(cls, value: str) -> str:
        if value not in EVENT_TYPES:
            raise ValueError(f"no event type {value!r} (docs/events.md lists them)")
        return value

    @field_validator("within")
    @classmethod
    def _within(cls, value: str) -> str:
        if parse_duration(value) > MAX_WITHIN:
            raise ValueError("at most 1d")
        return value

    @field_validator("command")
    @classmethod
    def _command(cls, value: str | None) -> str | None:
        if value is not None and (
            not value.strip("*?") or any(unicodedata.category(c) in _HIDDEN for c in value)
        ):
            raise ValueError("name the command: plain text, not only wildcards")
        return value

    @model_validator(mode="after")
    def _tied(self) -> Correlation:
        if not self.same:
            raise ValueError("same: account, address or both (a partner by anyone isn't one)")
        carried = WRITERS[self.event][1]
        missing = [name for name in self.same if name not in carried]
        if missing:
            raise ValueError(
                f"{self.event} events carry no {', '.join(missing)}: `same` can't use it"
            )
        if self.command is not None and self.event not in ("sudo.command",):
            raise ValueError("only sudo.command events carry a command")
        if self.command is not None and not self.names_a_program():
            raise ValueError(
                "a command starts with the program's full path, no wildcards in it:"
                " /usr/bin/git -C /srv/app pull, not *git pull"
            )
        return self

    def names_a_program(self) -> bool:
        """The command starts with a program's full path, no wildcard in it:
        `/usr/bin/git -C /srv/app pull`, not `*git*` or `/*`."""
        if self.command is None:
            return False
        program = self.command.split(" ", 1)[0]
        return program.startswith("/") and len(program) > 1 and not set(program) & {"*", "?"}


class Match(BaseModel):
    model_config = ConfigDict(extra="forbid")

    check: str
    variant: str | None = None
    account: str | None = None
    group: str | None = None
    key: str | None = None
    module: str | None = None
    package: str | None = None
    program: str | None = None
    address: str | None = None  # an address or a network, host bits zero
    path: str | None = None  # an anchored pattern: * within a directory, ** across
    exe: str | None = None  # a process's executable, as a path pattern
    # A container's name (with its runtime: "docker: cadvisor") and its
    # image's repository (gcr.io/cadvisor/cadvisor: no tag, so a rule
    # survives version bumps). They narrow a rule only together.
    container: str | None = None
    image: str | None = None
    pack: str | None = None  # a threat pack's id (pack.exposure, pack.detection findings)
    correlated_with: Correlation | None = None

    @field_validator("address")
    @classmethod
    def _network(cls, value: str | None) -> str | None:
        if value is not None:
            # strict: 203.0.113.10/24 is a typo, not the whole /24.
            ipaddress.ip_network(value, strict=True)
        return value

    @field_validator("path", "exe")
    @classmethod
    def _pattern(cls, value: str | None) -> str | None:
        if value is not None:
            check_pattern(value)
        return value

    @model_validator(mode="after")
    def _condition_names_the_account(self) -> Match:
        # A condition reads what the host logged: whoever holds the account
        # can run the same command. So it may only ever explain one named
        # account, never every account (broad or not).
        if self.correlated_with is not None and self.account is None:
            raise ValueError(
                "a rule with correlated_with must name the account (and, where the deploys"
                " come from a known network, an address): whoever holds an account can run"
                " the same command"
            )
        return self

    @model_validator(mode="after")
    def _names_the_pack(self) -> Match:
        # A rule for one pack's findings mustn't hide every later pack's.
        if self.check in ("pack.exposure", "pack.detection") and self.pack is None:
            raise ValueError(f"a rule for {self.check} must name the pack (pack: its id)")
        return self

    @model_validator(mode="after")
    def _names_the_package(self) -> Match:
        # Software nothing signed vouches for (the Arch and Omarchy plan, decision 3): a rule for
        # one package mustn't hide the next one built on the machine.
        if (
            self.check == "software.packages"
            and self.variant in ("foreign", "replaced", "omarchy_name")
            and self.package is None
        ):
            raise ValueError(f"a rule for {self.variant} packages must name the package")
        return self

    @model_validator(mode="after")
    def _known_check(self) -> Match:
        checks = load_checks()
        if self.check not in checks:
            raise ValueError(f"no check {self.check!r}")
        variants = checks[self.check].variants
        if self.check == "pack.detection" and self.variant is not None:
            # One pack detection: "pack-id/detection-id", of the pack named.
            pack, _, detection = self.variant.partition("/")
            if not (_PACK_PART.fullmatch(pack) and _PACK_PART.fullmatch(detection)):
                raise ValueError(f"a pack.detection variant is pack-id/detection-id, not"
                                 f" {self.variant!r}")  # fmt: skip
            if self.pack is not None and pack != self.pack:
                raise ValueError(f"variant {self.variant!r} is another pack's than {self.pack!r}")
        elif self.variant is not None and self.variant not in variants:
            known = ", ".join(variants) if variants else "none"
            raise ValueError(
                f"{self.check} has no variant {self.variant!r} (its variants: {known})"
            )
        return self

    def entity_fields(self) -> dict[str, str]:
        return {
            name: getattr(self, name)
            for name in (*EXACT_FIELDS, "address", *PATTERN_FIELDS)
            if getattr(self, name) is not None
        }

    def narrow(self) -> bool:
        """Names something that limits it: not only the check, a process's
        own name, every address (/0) or every path (/**)."""
        # Whoever runs containers chooses both a container's name and its
        # image: together they narrow a rule, either alone doesn't.
        if self.container is not None and self.image is not None:
            return True
        for name in NARROWING:
            value = getattr(self, name)
            if value is None:
                continue
            if name == "address" and ipaddress.ip_network(value).prefixlen == 0:
                continue
            # A pattern of wildcards alone (/**, /*/**, /**/*) is every path.
            segments = value.strip("/").split("/")
            if name in PATTERN_FIELDS and all(set(s) <= {"*"} for s in segments):
                continue
            return True
        return False


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    match: Match
    reason: str = Field(min_length=1)
    owner: str = Field(min_length=1)
    expires: date | Literal["never"]
    # A rule that doesn't narrow (see Match.narrow) suppresses every finding
    # of its check (or variant): allowed only when said explicitly.
    broad: bool = False

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        if not _ID.fullmatch(value):
            raise ValueError("lower-case letters, digits, '.', '_' and '-'; at most 63")
        return value

    @field_validator("reason", "owner")
    @classmethod
    def _said(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must say something")
        return value.strip()

    @model_validator(mode="after")
    def _narrow_or_broad(self) -> Rule:
        if not self.match.narrow() and not self.broad:
            raise ValueError(
                "matches every finding of its check (it names nothing that narrows it: a"
                " program name, every address or every path doesn't): name an account,"
                " address, path, exe…, or set `broad: true` to mean it"
            )
        return self


class Disable(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    reason: str = Field(min_length=1)
    owner: str = Field(min_length=1)


WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_CLOCK = re.compile(r"([01]\d|2[0-3]):[0-5]\d")
# What a maintenance window does to the findings planned work explains
# (reboots now; package changes with plan 2.6), by check and variant:
# "info" makes them informational; "step" lowers them one band, never
# below low. An unclean reboot (no shutdown recorded: a crash, a power
# loss, a forced reset) only steps down: the tool knows when the host came
# back, not when it went down, and a forced reset timed for the patch night
# must stay visible (decided with John, 2026-10-28).
MAINTENANCE = {
    ("system.reboot", "unexplained"): "info",
    ("system.reboot", "unclean"): "step",
    # Installs carry their times; removals don't, so no window covers them.
    ("software.packages", "installed"): "info",
}
_STEP = {"critical": "high", "high": "medium", "medium": "low", "low": "low", "info": "info"}


class Window(BaseModel):
    """Planned maintenance: weekly (`every` days, `from`–`to` in `tz`), or
    once (`start`–`end`, with their UTC offsets). Reboots inside it are
    informational."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    id: str
    every: list[Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]] | None = None
    start_time: str | None = Field(default=None, alias="from")
    end_time: str | None = Field(default=None, alias="to")
    tz: str | None = None  # weekly windows: their time zone (UTC if not given)
    start: datetime | None = None
    end: datetime | None = None
    reason: str = Field(min_length=1)
    owner: str = Field(min_length=1)
    expires: date | Literal["never"]

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        if not _ID.fullmatch(value):
            raise ValueError("lower-case letters, digits, '.', '_' and '-'; at most 63")
        return value

    @field_validator("start_time", "end_time", mode="before")
    @classmethod
    def _clock(cls, value: Any) -> Any:
        if isinstance(value, int):
            # YAML reads an unquoted 02:00 as a number (sexagesimal).
            raise ValueError("quote clock times: '02:00'")
        if value is not None and not _CLOCK.fullmatch(str(value)):
            raise ValueError("a clock time, HH:MM")
        return value

    @field_validator("tz")
    @classmethod
    def _zone(cls, value: str | None) -> str | None:
        if value is None:
            return value
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError):
            raise ValueError(
                f"no time zone {value!r} (use e.g. UTC, America/Los_Angeles)"
            ) from None
        return value

    @model_validator(mode="after")
    def _one_form(self) -> Window:
        weekly = self.every is not None or self.start_time is not None or self.end_time is not None
        once = self.start is not None or self.end is not None
        if weekly == once:
            raise ValueError("either weekly (every, from, to) or once (start, end)")
        if weekly:
            if not self.every or self.start_time is None or self.end_time is None:
                raise ValueError("a weekly window needs every, from and to")
            if self.start_time == self.end_time:
                raise ValueError("from and to are the same time")
        else:
            if self.start is None or self.end is None:
                raise ValueError("a one-off window needs start and end")
            if self.tz is not None:
                raise ValueError("a one-off window's times carry their offsets: no tz")
            if self.start.tzinfo is None or self.end.tzinfo is None:
                raise ValueError("start and end need their UTC offset (2026-11-01T02:00:00-07:00)")
            if self.end <= self.start:
                raise ValueError("end is not after start")
        return self

    def covers(self, moment: datetime) -> bool:
        if self.start is not None and self.end is not None:
            return self.start <= moment < self.end
        # Local wall-clock time. On the day clocks go forward, a window inside
        # the skipped hour covers nothing; on the day they go back, the
        # repeated hour is covered twice (docs/whitelists.md).
        local = moment.astimezone(ZoneInfo(self.tz or "UTC"))
        clock = local.strftime("%H:%M")
        day = WEEKDAYS[local.weekday()]
        before = WEEKDAYS[(local.weekday() - 1) % 7]
        days = self.every or []
        if self.start_time < self.end_time:
            return day in days and self.start_time <= clock < self.end_time
        # Across midnight: the evening of a listed day, or the morning after.
        return (day in days and clock >= self.start_time) or (
            before in days and clock < self.end_time
        )


ACCOUNT_WINDOW_LIMIT = timedelta(days=1)  # the longest window an expected account may name
# The longest one-off window that lowers a deploy's own changes (DD.4, John 2026-11-29).
SPAN_WINDOW_LIMIT = timedelta(days=1)
# A host clock this far off the controller's moves every logged time: none is judged by it.
LARGE_CLOCK_OFFSET = timedelta(seconds=120)
# Never made informational by a window over work: how its times would be moved.
_SPAN_NEVER = frozenset({"clock.jump"})
_ACCOUNT_UNDONE = ("deleted", "renamed")  # logged after its making: not the account made then


class ExpectedAccount(BaseModel):
    """An account the operator is about to make (a deploy's user): it covers only what making
    it shows, its "A new account" (account.changes), its creation in the logs
    (account.log_changes) and its home's copies of /etc/skel (persistence.changes' skel_copy,
    every path in the homes of accounts expected and made). Never its keys, its sudo rules or
    anything else it does: those are what an intruder would add, and need rules of their own
    (DD.4, John 2026-11-29).

    Only when it was made in the one-off maintenance window it names (`during`, in its own
    layer, at most a day long): its creation logged inside it, at a time the host's clock and
    zone vouch for, none outside it, and the account never deleted or renamed in the logs. The
    snapshot's findings carry no time, so the logs vouch for them: with no creation logged, or
    any doubt, nothing is hidden (a `deploy` account made later, by anyone, or another account
    renamed to it, is reported: #281's reviews)."""

    model_config = ConfigDict(extra="forbid")

    id: str
    account: str = Field(min_length=1)
    home: str | None = None  # its home, when not /home/<account>
    during: str  # the id of the one-off maintenance window it is made in, in the same layer
    reason: str = Field(min_length=1)
    owner: str = Field(min_length=1)
    expires: date | Literal["never"]

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        if not _ID.fullmatch(value):
            raise ValueError("lower-case letters, digits, '.', '_' and '-'; at most 63")
        return value

    @field_validator("account")
    @classmethod
    def _name(cls, value: str) -> str:
        if not re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}\$?", value) or value == "root":
            raise ValueError("an account name, not root")
        return value

    @field_validator("home")
    @classmethod
    def _home(cls, value: str | None) -> str | None:
        if value is None:
            return value
        parts = value.strip("/").split("/")
        if (
            not value.startswith("/")
            or len(parts) < 2
            or any(part in ("", ".", "..") or "*" in part for part in parts)
            or not value.isprintable()
            or parts[0] == "root"
        ):
            raise ValueError("an absolute home folder two levels deep or more, without patterns")
        return "/" + "/".join(parts)

    @field_validator("reason", "owner")
    @classmethod
    def _said(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must say something")
        return value.strip()

    @property
    def home_folder(self) -> str:
        return self.home or f"/home/{self.account}"

    def _created(self, finding: dict[str, Any]) -> bool:
        return (
            finding.get("check") == "account.log_changes"
            and finding.get("variant") == "created"
            and (finding.get("entities") or []) == [f"account:{self.account}"]
        )

    def made_in(
        self, window: Window | None, findings: list[dict[str, Any]], events: list | None
    ) -> bool:
        """Whether the logs show it made inside the window, at a time they vouch for, and
        never outside it, deleted or renamed."""
        if window is None or events is None:
            return False
        named = f"account:{self.account}"
        times = []
        for f in findings:
            if (
                f.get("check") == "account.log_changes"
                and f.get("variant") in _ACCOUNT_UNDONE
                and named in (f.get("entities") or [])
            ):
                return False
            if self._created(f):
                if not _times_vouched(f, events):
                    return False
                times.append(_moment(f.get("first_seen")))
        return bool(times) and all(t is not None and window.covers(t) for t in times)

    def covers(
        self, finding: dict[str, Any], made_in_window: bool = False, made_homes: tuple = ()
    ) -> bool:
        """`made_homes`: the homes of every expected account the logs show made in its window
        (one skel_copy finding holds every new home's copies)."""
        if not made_in_window:
            return False
        check, variant = finding.get("check"), finding.get("variant")
        entities = finding.get("entities") or []
        if check == "account.changes" and variant == "new":
            return entities == [f"account:{self.account}"]
        if self._created(finding):
            return True
        if check == "persistence.changes" and variant == "skel_copy":
            homes = [h + "/" for h in {self.home_folder, *made_homes}]
            mine = "path:" + self.home_folder + "/"

            def inside(entity: Any) -> bool:
                return isinstance(entity, str) and any(
                    entity.startswith("path:" + h) for h in homes
                )

            return (
                bool(entities)
                and all(inside(e) for e in entities)
                and any(isinstance(e, str) and e.startswith(mine) for e in entities)
            )
        return False


def _times_vouched(finding: dict[str, Any], events: list, corrected: bool = False) -> bool:
    """Every event behind a log finding has a time the host's clock and zone vouch for (not a
    syslog date read in an assumed zone, nor one marked uncertain). With `corrected`, each also
    has a time corrected by the host's measured offset, and that offset is small: a clock set
    back by hours moves every logged time, earlier work into a window too."""
    refs = [e.get("event") for e in finding.get("evidence") or [] if isinstance(e, dict)]
    refs = [r for r in refs if r is not None]
    if not refs:
        return False
    for ref in refs:
        if not isinstance(ref, int) or not 0 <= ref < len(events):
            return False
        event = events[ref]
        fields = getattr(event, "fields", None)
        if fields is None and isinstance(event, dict):
            fields = event.get("fields")
        if (
            not isinstance(fields, dict)
            or fields.get("time_uncertain")
            or fields.get("zone_assumed")
        ):
            return False
        if corrected:
            at, fixed = _event_time(event, "time"), _event_time(event, "corrected")
            if at is None or fixed is None or abs(fixed - at) > LARGE_CLOCK_OFFSET:
                return False
    return True


def _event_time(event: Any, name: str) -> datetime | None:
    value = getattr(event, name, None)
    if value is None and isinstance(event, dict):
        value = event.get(name)
    return _moment(value) if isinstance(value, str) else None


class Layer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profiles: list[str] = []
    rules: list[Rule] = []
    disable: list[Disable] = []
    maintenance: list[Window] = []
    accounts: list[ExpectedAccount] = []  # expected new accounts (counted as rules)

    @model_validator(mode="after")
    def _account_windows(self) -> Layer:
        """An expected account's window is in its own layer (so no host's set lacks it), one-off,
        and at most a day long."""
        windows = {w.id: w for w in self.maintenance}
        for account in self.accounts:
            window = windows.get(account.during)
            if window is None or window.start is None or window.end is None:
                raise ValueError(
                    f"account {account.id!r}: during {account.during!r} must name a one-off "
                    "maintenance window (start, end) in the same file"
                )
            if window.end - window.start > ACCOUNT_WINDOW_LIMIT:
                raise ValueError(
                    f"account {account.id!r}: its window {window.id!r} is longer than a day"
                )
        return self


@dataclass
class Placed:
    """A rule, or a maintenance window, and where it came from."""

    rule: Rule | Window | ExpectedAccount
    layer: str  # "profile base", "global", "group web", "host web01"
    file: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "layer": self.layer,
            "file": self.file,
            **self.rule.model_dump(mode="json", by_alias=True, exclude_none=True),
        }

    def live(self, today: date) -> bool:
        return self.rule.expires == "never" or self.rule.expires >= today


@dataclass
class Whitelist:
    rules: list[Placed] = field(default_factory=list)  # narrowest layer first
    disabled: list[dict[str, Any]] = field(default_factory=list)
    windows: list[Placed] = field(default_factory=list)  # maintenance

    def digest(self) -> str:
        """What the set does, not where its files are: a home restored or moved to another
        folder has the same set, so its stored results don't read as scored against another.
        Each rule's layer stays in, as a rule from another layer is another set."""

        def placed(p: Placed) -> dict[str, Any]:
            return {k: v for k, v in p.as_dict().items() if k != "file"}

        canonical = json.dumps(
            {
                "rules": [placed(p) for p in self.rules],
                "disabled": self.disabled,
                "windows": [placed(p) for p in self.windows],
            },
            sort_keys=True,
        )
        return hashlib.sha256(canonical.encode()).hexdigest()

    def expired(self, today: date | None = None) -> list[str]:
        today = today or datetime.now(UTC).date()
        return [f"{p.layer}/{p.rule.id}" for p in [*self.rules, *self.windows] if not p.live(today)]

    def _span(
        self,
        findings: list[dict[str, Any]],
        events: list | None,
        span: dict[str, Any] | None,
    ) -> int:
        """Planned work done between two collections (a deploy, DD.4: John 2026-11-29): when
        a one-off window, at most a day long, holds the whole stretch a medium or low
        compromise finding comes from, it becomes informational (John, 2026-11-29: the work's
        own findings count for nothing), marked as maintenance with its own band. Its stretch is the
        baseline's collection to this one for a change since the baseline (the previous
        collection's, when every change is made since it: `since_previous`, so a collection
        just before the deploy will do), and its logged times (vouched for by the host) for an
        event. Highs, the strongest kinds (NAMED_ONLY),
        a finding resting on neither, and chains are left as they are: an intruder working
        in the window still shows."""
        span = span or {}
        baseline, collected = _moment(span.get("baseline")), _moment(span.get("collected"))
        previous = _moment(span.get("previous"))
        once = [
            p
            for p in self.windows
            if p.rule.start is not None
            and p.rule.end is not None
            and p.rule.end - p.rule.start <= SPAN_WINDOW_LIMIT
            # The host's own file: a window in a wider layer would cover every host collected
            # in it, the ones the work never touched too (#283's review).
            and p.layer.startswith("host ")
            # Live when this collection was made: an expired notice is switched off.
            and (
                p.rule.expires == "never"
                or (collected is not None and p.rule.expires >= collected.date())
            )
        ]
        if not once:
            return 0
        changed = 0
        for finding in findings:
            if (
                finding.get("maintenance")
                or finding.get("band") not in ("medium", "low")
                or finding.get("category") != "compromise indicator"
                or (finding.get("check"), finding.get("variant")) in NAMED_ONLY
                or finding.get("check") in _SPAN_NEVER
                or str(finding.get("check", "")).startswith("pack.")
                # A threat pack weighs it as its exploited threat: not the work's.
                or finding.get("raised_by_pack")
                or finding.get("likelihood_ratio") is not None
                # A comparison that may be wrong (an incomplete baseline makes an older file
                # read as added): not known to be the work's (#283's re-review).
                or finding.get("uncertain")
            ):
                continue
            evidence = [e for e in finding.get("evidence") or [] if isinstance(e, dict)]
            changes = [e for e in evidence if "change" in e]
            logged = [e for e in evidence if "event" in e]
            if not changes and not logged or len(changes) + len(logged) != len(evidence):
                continue  # rests on something else (the host's state now): not the work's
            moments = []
            if changes:
                # The work's stretch: from the baseline, or from the previous collection when
                # every change is in the comparison with it (assess.mark_since_previous).
                since = previous if finding.get("since_previous") else baseline
                if since is None or collected is None:
                    continue
                moments += [since, collected]
            if logged:
                if not cites_every_event(finding):
                    continue  # its uncited events' times can't be vouched for
                start, end = _moment(finding.get("first_seen")), _moment(finding.get("last_seen"))
                if start is None or end is None or events is None:
                    continue
                if not _times_vouched({"evidence": logged}, events, corrected=True):
                    continue
                # Each cited event's too: some are outside the stretch a burst is dated by.
                moments += [start, end]
                moments += [_event_time(events[e["event"]], "corrected") for e in logged]
            window = next((p for p in once if all(p.rule.covers(m) for m in moments)), None)
            if window is None:
                continue
            finding["maintenance"] = {
                "window": window.rule.id,
                "layer": window.layer,
                "reason": window.rule.reason,
                "band": finding["band"],
                "span": True,
            }
            finding["band"] = "info"
            changed += 1
        return changed

    def _maintenance(self, findings: list[dict[str, Any]], today: date) -> int:
        """Planned work: a finding a window covers, of a kind planned work
        explains, is lowered (MAINTENANCE), keeping its band to show."""
        changed = 0
        for finding in findings:
            # Applied afresh each time: undo an earlier application first.
            earlier = finding.pop("maintenance", None)
            if earlier:
                finding["band"] = earlier["band"]
            effect = MAINTENANCE.get((finding.get("check"), finding.get("variant")))
            if effect is None:
                continue
            # The whole outage inside one window: the shutdown (or, for an
            # unclean reboot, the last thing logged before it) and the boot.
            start = _moment(finding.get("first_seen"))
            end = _moment(finding.get("last_seen"))
            if start is None or end is None or not timedelta(0) <= end - start < timedelta(days=1):
                continue
            # A window counts for events up to its expiry: an expired window
            # still explains the reboots it covered (scores don't jump on
            # its expiry day).
            window = next(
                (
                    p
                    for p in self.windows
                    if (p.rule.expires == "never" or p.rule.expires >= end.date())
                    and p.rule.covers(start)
                    and p.rule.covers(end)
                ),
                None,
            )
            if window is None:
                continue
            lowered = "info" if effect == "info" else _STEP[finding["band"]]
            if lowered == finding["band"]:
                continue
            finding["maintenance"] = {
                "window": window.rule.id,
                "layer": window.layer,
                "reason": window.rule.reason,
                "band": finding["band"],
            }
            finding["band"] = lowered
            changed += 1
        return changed

    def apply(
        self,
        findings: list[dict[str, Any]],
        today: date | None = None,
        events: list | None = None,
        span: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Mark each finding a live rule matches with `suppressed_by` (the
        first match, narrowest layer first); returns what the assessment
        records: the set's hash, its rules, the expired ones, and counts."""
        today = today or datetime.now(UTC).date()
        maintenance = self._maintenance(findings, today)
        work = self._span(findings, events, span)
        live = [p for p in self.rules if p.live(today)]
        matched: dict[str, int] = {}
        partners: dict = {}  # each condition's partners, worked out once
        windows = {p.rule.id: p.rule for p in self.windows}
        made = {  # expected accounts the logs show made in their window (None: disabled)
            p.rule.id: p.rule.made_in(windows.get(p.rule.during), findings, events)
            for p in live
            if isinstance(p.rule, ExpectedAccount)
        }
        made_homes = tuple(
            p.rule.home_folder
            for p in live
            if isinstance(p.rule, ExpectedAccount) and made[p.rule.id]
        )
        for finding in findings:
            finding.pop("suppressed_by", None)
            for placed in live:
                rule = placed.rule
                if (
                    rule.covers(finding, made[rule.id], made_homes)
                    if isinstance(rule, ExpectedAccount)
                    else matches(rule.match, finding, events, partners)
                ):
                    finding["suppressed_by"] = {
                        "rule": placed.rule.id,
                        "layer": placed.layer,
                        "file": placed.file,
                        "reason": placed.rule.reason,
                        "owner": placed.rule.owner,
                    }
                    key = f"{placed.layer}/{placed.rule.id}"
                    matched[key] = matched.get(key, 0) + 1
                    break
        return {
            "hash": self.digest(),
            "as_of": today.isoformat(),
            "rules": [p.as_dict() for p in self.rules],
            "disabled": self.disabled,
            "expired": self.expired(today),
            "matched": matched,
            "suppressed": sum(1 for f in findings if f.get("suppressed_by")),
            "windows": [p.as_dict() for p in self.windows],
            "maintenance": maintenance,
            "work": work,  # findings a window over planned work made informational
        }


def reapply(
    findings: list[dict[str, Any]],
    whitelist: Whitelist | None,
    today: date | None = None,
    events: list | None = None,
    span: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Stored findings under another whitelist (or none): earlier
    suppressions and maintenance undone, then this one applied. `span`: the
    collections the findings compare (an assessment's "span")."""
    if whitelist is not None:
        applied = whitelist.apply(findings, today, events, span)
    else:
        applied = None
        for finding in findings:
            finding.pop("suppressed_by", None)
            earlier = finding.pop("maintenance", None)
            if earlier:
                finding["band"] = earlier["band"]
    attack.mark(findings)  # the bands may have moved either way
    return applied


def _moment(text: str | None) -> datetime | None:
    try:
        moment = datetime.fromisoformat(text) if text else None
    except ValueError:
        return None
    if moment is not None and moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment


# --- Matching ----------------------------------------------------------------------------


# Kinds of finding only a rule that names them can cover: the strongest form
# of a check, which a rule written for its weaker forms mustn't hide (#189: a
# module that isn't its package's file, under a rule for unchecked changes; #217:
# its owner moved, which is how such a module would be hidden).
NAMED_ONLY = {
    # Software nothing signed vouches for (the Arch and Omarchy plan, decision 3): a rule names it.
    ("software.packages", "foreign"),
    ("software.packages", "replaced"),
    ("software.packages", "omarchy_name"),
    ("pam.changes", "differs"),
    ("pam.changes", "owner_changed"),
    ("pam.changes", "owners_cut"),
    ("pam.changes", "owners_unread"),
    ("pam.changes", "owner_unverified"),
    ("pam.changes", "version_unverified"),
    ("pam.changes", "packages_unread"),
    ("pam.changes", "unhashed"),
    ("pam.changes", "elsewhere"),
    ("pam.changes", "unexamined"),  # couldn't be read: how a change would go unseen
    # pacman's repositories: one put above the others, or signatures turned off. A rule for a
    # known edit of pacman.conf mustn't hide them.
    ("software.repository", "above"),
    ("software.repository", "signatures"),
    # A home's bin file named like a system command: a rule for a home's churn mustn't hide it.
    ("persistence.homes", "home_bin_shadow"),
    ("persistence.changes", "home_bin_system"),
    ("persistence.changes", "home_bin_unchecked"),
    # One finding for many files (#250): only a rule that names it hides it.
    *(
        (check, variant)
        for check in ("pam.changes", "persistence.changes", "net.config")
        for variant in ("package_update", "package_new")
    ),
    ("software.repository", "package_update"),
}


def matches(
    match: Match, finding: dict[str, Any], events: list | None = None, cache: dict | None = None
) -> bool:
    """Every field the rule gives must match, and must cover every entity of
    its kind the finding names (one known file doesn't vouch for another in
    the same finding); a finding whose entity list is partial matches no
    rule that names an entity."""
    if finding.get("check") != match.check:
        return False
    if match.variant is not None and finding.get("variant") != match.variant:
        return False
    if match.variant is None and (finding.get("check"), finding.get("variant")) in NAMED_ONLY:
        return False
    named = match.entity_fields()
    if named and finding.get("entities_complete") is False:
        return False
    entities: dict[str, list[str]] = {}
    for entity in finding.get("entities") or []:
        kind, _, value = str(entity).partition(":")
        entities.setdefault(kind, []).append(value)
    for name, wanted in named.items():
        values = entities.get(name, [])
        if not values:
            return False
        if name in EXACT_FIELDS:
            ok = all(v == wanted for v in values)
        elif name == "address":
            network = ipaddress.ip_network(wanted)
            ok = all(_in(v, network) for v in values)
        else:
            ok = all(path_matches(wanted, v) for v in values)
        if not ok:
            return False
    if match.correlated_with is not None:
        return correlated(match.correlated_with, finding, events, cache)
    return True


def _in(value: str, network) -> bool:
    """An address, or a network (a finding about a source network), inside
    the rule's network."""
    if "/" in value:
        try:
            within = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
        return within.version == network.version and within.subnet_of(network)
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.version == network.version and address in network


_HIDDEN = {"Cc", "Cf", "Zl", "Zp"}


def clean(path: str) -> bool:
    """Only plain absolute paths match a pattern: `/var/www/**` must not
    match `/var/www/../../etc/shadow`, `/var/www/./x`, `/var/www//x`, nor a
    name hiding a control, format (bidi) or line-separator character."""
    if not path.startswith("/") or len(path) > MAX_PATH or "//" in path:
        return False
    if any(part in (".", "..") for part in path.split("/")[1:]):
        return False
    return not any(unicodedata.category(c) in _HIDDEN for c in path)


def check_pattern(pattern: str) -> None:
    """A pattern: absolute; `**` only as a whole segment; at most four `**`;
    no hidden characters."""
    if not pattern.startswith("/"):
        raise ValueError("a path pattern must start with /")
    if len(pattern) > MAX_PATH or any(unicodedata.category(c) in _HIDDEN for c in pattern):
        raise ValueError("a path pattern must be plain text")
    segments = pattern.split("/")[1:]
    for segment in segments:
        if "**" in segment and segment != "**":
            raise ValueError("** stands only for whole directories: /a/**/b, not /a/x**")
    if segments.count("**") > 4:
        raise ValueError("at most four ** in a pattern")


def path_matches(pattern: str, path: str) -> bool:
    """Anchored: `*` and `?` stay within one directory, `**` is any number
    of whole directories, anything else is literal. Matched segment by
    segment with memoised dynamic programming, never a backtracking regex,
    so a long or crafted name costs at most len(pattern) × len(path)."""
    if not clean(path):
        return False
    pats = pattern.split("/")[1:]
    parts = path.split("/")[1:]
    # after[j]: pats[i:] matches parts[j:], filled from the last pattern
    # segment back to the first (no recursion, however deep the path).
    after = [False] * len(parts) + [True]
    for i in range(len(pats) - 1, -1, -1):
        now = [False] * (len(parts) + 1)
        for j in range(len(parts), -1, -1):
            if pats[i] == "**":
                now[j] = after[j] or (j < len(parts) and now[j + 1])
            else:
                now[j] = j < len(parts) and after[j + 1] and _segment(pats[i], parts[j])
        after = now
    return after[0]


@functools.lru_cache(maxsize=4096)
def _places(pattern: str) -> tuple[int, int, int, dict[str, int]]:
    """A pattern's length with runs of `*` as one, and where in it stars, `?` and each other
    character stand, as the bits of a number."""
    pattern = re.sub(r"\*{2,}", "*", pattern)
    stars = anything = 0
    letters: dict[str, int] = {}
    for i, p in enumerate(pattern):
        if p == "*":
            stars |= 1 << i
        elif p == "?":
            anything |= 1 << i
        else:
            letters[p] = letters.get(p, 0) | 1 << i
    return len(pattern), stars, anything, letters


def _segment(pattern: str, name: str) -> bool:
    """One directory's name against `*` and `?`. Every place in the pattern the name could have
    reached is one bit of a number, moved along together: one step for each character of the
    name, however many wildcards there are, and never any going back."""
    if "*" not in pattern and "?" not in pattern:
        return pattern == name
    length, stars, anything, letters = _places(pattern)
    reached = 1 | (stars & 1) << 1  # a star can also match nothing
    for char in name:
        reached = (reached & (letters.get(char, 0) | anything)) << 1 | (reached & stars)
        if not reached:
            return False
        reached |= (reached & stars) << 1
    return bool(reached >> length & 1)


# --- Loading -----------------------------------------------------------------------------


class _StrictLoader(yaml.SafeLoader):
    """safe_load, refusing a key given twice in one mapping (a reviewer sees
    the first, YAML keeps the last)."""


def _no_duplicates(loader: _StrictLoader, node: yaml.MappingNode, deep: bool = False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if isinstance(key, list | dict | set):
            raise yaml.constructor.ConstructorError(
                None, None, "a key that is a list or a mapping", key_node.start_mark
            )
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"the key {key!r} is given twice", key_node.start_mark
            )
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates)


def directory(home: Path) -> Path:
    return home / "whitelist"


def layer_files(home: Path, host: str, group: str | None) -> list[tuple[str, Path]]:
    """(label, file) from the widest layer to the narrowest. A missing file
    is left out; one that exists but isn't a readable regular file, or one
    named `.yml`, is an error: skipping it could bring back rules it
    switches off."""
    base = directory(home)
    candidates = [("global", base / "global.yaml")]
    if group:
        candidates.append((f"group {group}", base / "groups" / f"{group}.yaml"))
    candidates.append((f"host {host}", base / "hosts" / f"{host}.yaml"))
    found = []
    for label, path in candidates:
        other = path.with_suffix(".yml")
        if other.exists() or other.is_symlink():
            raise WhitelistError(f"{other}: whitelist files are named .yaml")
        if path.is_symlink() and not path.exists():
            raise WhitelistError(f"{path}: a link to nothing")
        if path.exists() and not path.is_file():
            raise WhitelistError(f"{path}: not a regular file")
        if path.is_file():
            found.append((label, path))
    return found


MAX_PROBLEMS = 50  # of one file's mistakes, listed


def read_layer(path: Path) -> Layer:
    """One file, validated strictly; an error says the file and the line."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise WhitelistError(f"{path}: can't be read: {exc}") from None
    try:
        data = yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - a SafeLoader subclass
    except (yaml.YAMLError, ValueError) as exc:
        raise WhitelistError(f"{path}: not valid YAML: {exc}") from None
    except RecursionError:
        raise WhitelistError(f"{path}: not valid YAML: nested too deeply") from None
    except (LookupError, AttributeError, TypeError):
        # PyYAML's own errors for a value its tag doesn't fit (KeyError for
        # `!!bool maybe`, IndexError for `!!int ''`).
        raise WhitelistError(
            f"{path}: not valid YAML: a value doesn't fit its tag (such as !!bool or !!timestamp)"
        ) from None
    try:
        return Layer.model_validate(data or {})
    except ValidationError as exc:
        problems = []
        try:
            node = yaml.compose(text)  # once: a file can have thousands of errors
        except yaml.YAMLError:
            node = None
        errors = exc.errors(include_url=False, include_context=False, include_input=False)
        for error in errors[:MAX_PROBLEMS]:
            where = ".".join(str(p) for p in error["loc"])
            line = _line(node, error["loc"])
            at = f" (line {line})" if line else ""
            problems.append(f"{where}{at}: {error['msg']}")
        if len(errors) > MAX_PROBLEMS:
            # The first ones are enough to start on, and a file can have
            # hundreds of thousands (an alias repeats its mistakes).
            problems.append(f"and {len(errors) - MAX_PROBLEMS} more")
        raise WhitelistError(f"{path}: " + "; ".join(problems)) from None


def _line(node: yaml.Node | None, location: tuple) -> int | None:
    """The line of a validation error's location in the YAML (composed, as
    `node`), as near as the location goes (validators add their own names
    to it)."""
    found = node
    for step in location:
        if isinstance(found, yaml.MappingNode) and isinstance(step, str):
            nxt = next((v for k, v in found.value if k.value == step), None)
        elif isinstance(found, yaml.SequenceNode) and isinstance(step, int):
            nxt = found.value[step] if step < len(found.value) else None
        else:
            nxt = None
        if nxt is None:
            break
        found = nxt
    return found.start_mark.line + 1 if found is not None else None


def profile_file(name: str) -> Path:
    if not _ID.fullmatch(name):
        raise WhitelistError(f"no profile {name!r}")
    path = PROFILES / f"{name}.yaml"
    if not path.is_file():
        known = ", ".join(sorted(p.stem for p in PROFILES.glob("*.yaml"))) or "none yet"
        raise WhitelistError(f"no profile {name!r} (profiles: {known})")
    return path


def build(layers: list[tuple[str, str, Layer]]) -> Whitelist:
    """Merge layers given widest first: the profiles each layer names, then
    its rules; `disable` removes a rule of a wider layer, which no narrower
    layer or profile may bring back. Rule ids are unique in the merged set."""
    placed: list[Placed] = []  # rules and windows: one namespace of ids
    disabled: list[dict[str, Any]] = []
    switched_off: dict[str, str] = {}

    def add(rule: Rule | Window | ExpectedAccount, label: str, file: str) -> None:
        if rule.id in switched_off:
            raise WhitelistError(
                f"{file}: rule {rule.id!r} was switched off by {switched_off[rule.id]}"
            )
        if any(p.rule.id == rule.id for p in placed):
            raise WhitelistError(f"{file}: rule id {rule.id!r} is already used in the set")
        placed.append(Placed(rule, label, file))

    applied: set[str] = set()
    for label, file, layer in layers:
        for name in layer.profiles:
            if name in applied:
                continue  # named by a wider layer too: its rules are in already
            applied.add(name)
            path = profile_file(name)
            profile = read_layer(path)
            # Named by its place in the package, not where it is installed:
            # the set's hash is the same on every machine.
            for rule in [*profile.rules, *profile.accounts, *profile.maintenance]:
                add(rule, f"profile {name}", f"checker/profiles/{name}.yaml")
        for item in layer.disable:
            before = len(placed)
            placed = [p for p in placed if p.rule.id != item.id]
            if len(placed) == before and not ("base" not in applied and item.id in _base_ids()):
                # One of the base profile's while it's off (base_profile: false)
                # changes nothing: kept, so turning it off breaks no set.
                raise WhitelistError(f"{file}: disable {item.id!r}: no such rule in a wider layer")
            switched_off[item.id] = label
            disabled.append(
                {"id": item.id, "by": label, "reason": item.reason, "owner": item.owner}
            )
        for rule in [*layer.rules, *layer.accounts, *layer.maintenance]:
            add(rule, label, file)
    placed.reverse()  # narrowest first: its rule is the one named when several match
    rules = [p for p in placed if isinstance(p.rule, (Rule, ExpectedAccount))]
    windows = [p for p in placed if isinstance(p.rule, Window)]
    return Whitelist(rules, disabled, windows)


DEFAULTS = "defaults"
BASE_PROFILE = "checker/profiles/base.yaml"  # its rules' file, as build() names it


@functools.cache
def _base_ids() -> frozenset[str]:
    profile = read_layer(profile_file("base"))
    return frozenset(r.id for r in [*profile.rules, *profile.accounts, *profile.maintenance])


def defaults(home: Path) -> list[tuple[str, str, Layer]]:
    """The widest layer of every host's set: the shipped `base` profile,
    unless the configuration turns it off (`base_profile: false`; plan
    first-check-false-alarms, decision 1b). A home not set up yet has it."""
    from checker.evidence import config_file, load_config

    try:
        on = not config_file(home).exists() or load_config(home).base_profile
    except (ValidationError, yaml.YAMLError, OSError, UnicodeDecodeError) as exc:
        raise WhitelistError(
            "config.yaml can't be read, so whether the base profile applies isn't known"
            f" ({type(exc).__name__}): `checker config show` says what's wrong"
        ) from None
    if not on:
        return []
    return [(DEFAULTS, "config.yaml (base_profile)", Layer(profiles=["base"]))]


def load(home: Path, host: str, group: str | None) -> Whitelist | None:
    """The merged whitelist for a host: the defaults, then its files; None
    when nothing applies to it (the base profile off and no file). Raises
    WhitelistError if any of its files is invalid (analysis refuses to run
    with an invalid set)."""
    layers = defaults(home) + [
        (label, str(path), read_layer(path)) for label, path in layer_files(home, host, group)
    ]
    return build(layers) if layers else None


def load_with(
    home: Path, host: str, group: str | None, layer: str, replacement: Path
) -> Whitelist | None:
    """load(), with `replacement` read in place of the host's `layer` file
    ("global", "group" or "host"), whether or not that file exists: what a
    proposed change would make the host's set."""
    if layer == "group" and not group:
        raise WhitelistError(f"{host} has no group in the inventory")
    label = {"global": "global", "group": f"group {group}", "host": f"host {host}"}[layer]
    files = {name: path for name, path in layer_files(home, host, group)}
    files[label] = replacement
    order = ["global", f"group {group}" if group else None, f"host {host}"]
    return build(
        defaults(home)
        + [(name, str(files[name]), read_layer(files[name])) for name in order if name in files]
    )


def for_host(home: Path, host: str, inventory) -> Whitelist | None:
    """load() with the host's group from the inventory (none if the host
    isn't in it)."""
    entry = next((h for h in inventory.hosts if h.name == host), None)
    return load(home, host, entry.group if entry else None)


def other_sets(home: Path, inventory) -> dict[str, Whitelist | None]:
    """Sets no inventory host uses: each host file of a host no longer in
    the inventory, and each group file no host belongs to (labelled
    "group <name>")."""
    base = directory(home)
    hosts = {h.name for h in inventory.hosts}
    groups = {h.group for h in inventory.hosts if h.group}
    found: dict[str, Whitelist | None] = {}
    for path in sorted((base / "hosts").glob("*.yaml")):
        if path.stem not in hosts:
            found[path.stem] = load(home, path.stem, None)
    for path in sorted((base / "groups").glob("*.yaml")):
        if path.stem not in groups:
            found[f"group {path.stem}"] = build(
                defaults(home) + [(f"group {path.stem}", str(path), read_layer(path))]
            )
    return found


def check_all(home: Path, inventory) -> list[str]:
    """Every file in the whitelist directory valid, and every set it makes
    buildable: for each inventory host, each group file (with no host), and
    each host file of a host no longer in the inventory."""
    errors = []
    base = directory(home)
    if base.exists():
        for path in sorted(base.rglob("*")):
            if path.is_dir() and not path.is_symlink():
                continue
            if path.suffix != ".yaml" or not path.is_file():
                errors.append(f"{path}: not a whitelist file (regular files named .yaml only)")
                continue
            try:
                read_layer(path)
            except WhitelistError as exc:
                errors.append(str(exc))
    if errors:
        return errors
    sets = [(h.name, h.group) for h in inventory.hosts]
    known = {h.name for h in inventory.hosts}
    sets += [("(no host)", p.stem) for p in sorted((base / "groups").glob("*.yaml"))]
    sets += [(p.stem, None) for p in sorted((base / "hosts").glob("*.yaml")) if p.stem not in known]
    for host, group in sets:
        try:
            load(home, host, group)
        except WhitelistError as exc:
            errors.append(f"{host}{f' (group {group})' if group else ''}: {exc}")
    return errors
