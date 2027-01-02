"""Whether a host was exposed to a threat a pack describes (plan 4.3):
which affected packages it has, vulnerable or fixed by its distribution's
own version ordering, since when, and whether services still run code from
before the fix.

Rules (plans/phase4, 4.3):
- An installed package is judged by every pack entry it matches (its
  release, its binary name, the entry's `versions` pattern on the
  installed version); it is vulnerable if any of them says so.
- An installed version the family's parser refuses (the package database
  is the server's own, which an intruder can write) is "can't judge":
  reported, and counted as exposed for the prior, never as fixed.
- On Arch and Omarchy an entry judges only its own repository's builds
  (Origins): one from Omarchy's repository, or built on the machine, that
  only Arch's entry names is "can't judge", older than Arch's fix or not.
  One whose repository isn't known is judged as Arch's and named in
  Exposure.untold, for a coverage line; where an entry for Omarchy's builds
  names it too, it is vulnerable or fixed only if both say so.
- A fixed host was exposed from the window's start until, at the latest,
  the fixed version's install time. That is when the package was last
  installed or updated, so the fix may have come earlier (a later routine
  update moves it); with no package history in the evidence, the latest
  is what is known, and the exposure, and the prior's raise, are upper
  limits, said as such. The version before isn't in the evidence either,
  so it is taken to have been vulnerable.
- On Ubuntu, a version from the package history is judged by the entries for
  the release the server had when that version was installed (Lists): a fixed
  24.04 build means nothing to 26.04's entries. When that can't be told, it
  is judged by the entries for the release now, which takes a build of
  another release that they name for one it can't judge, and says nothing of
  a package they don't name. The version installed now is always judged so,
  but for one the entries for the release now say nothing of, left from an
  earlier release whose entries call it vulnerable: that is "can't judge",
  not "not affected" (Lists.left_over).
- On the RHEL family a build names the release it was made for (.el9), and is
  judged by that release's entries, wherever the package history has it.
  What is installed now is judged as on Ubuntu. The upgrade itself isn't in
  dnf's history (ELevate, AlmaLinux 9 to 10, 2026-12-31): a package goes from
  one release's build to the next, or away, with no line for it. A fix from
  before it keeps its date if the next version known was fixed too. A
  vulnerable version that went without a line counts until the latest it can
  have been there.
- A package whose first change in a whole package history replaced a version
  that was fixed already was fixed by the time the history starts. If an
  upgrade of the RHEL family brought that version, it is the upgrade's time
  instead: what was there before isn't known. But it was only by that first
  change if the evidence shows that the history lacks lines there (_holes),
  if an earlier collection shows the package vulnerable since the start, or if
  the history starts with the server's making, and so should have the
  package's install. One that is gone now follows the same rules. A service's
  start is compared with the first change either way.
- A fixed package that was removed and is installed again, fixed, was fixed
  all along: not being there exposed nothing. That takes a package history
  with no part missing.
- A process whose name matches the pack's stale-code patterns and that
  started before the fix was installed still runs the old code.
"""

from __future__ import annotations

import fnmatch
import math
import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from itertools import accumulate
from typing import Any

from checker.packs.format import PACMAN_VERSION, Pack
from checker.packs.versions import VersionError, compare
from checker.snapshot import VERSIONED_PACKAGES

# os-release ID -> (pack release family, package manager)
FAMILIES = {
    "ubuntu": ("ubuntu", "dpkg"),
    "rhel": ("rhel", "rpm"),
    "rocky": ("rhel", "rpm"),
    "almalinux": ("rhel", "rpm"),
    # Rolling: one release, whatever version Omarchy gives itself. Not Arch's other
    # derivatives, whose own repositories hold packages of their own numbering.
    "arch": ("arch", "pacman"),
    "omarchy": ("arch", "pacman"),
}
VULNERABLE, FIXED, CANT_JUDGE = "vulnerable", "fixed", "can't judge"
NOT_AFFECTED, NOT_COVERED, UNKNOWN_RELEASE = "not affected", "not covered", "unknown release"


@dataclass(frozen=True)
class Origins:
    """Whose builds a pacman machine's packages are, by name (checker/official.py,
    pack_origins): pacman's records name no repository. `local`: built on the machine, or
    installed from a file; `omarchy`: in Omarchy's repository, on an Omarchy machine;
    `unknown`: Omarchy's or Arch's, and which isn't known (`why_unknown`). The last two are
    names judged as Arch's that may not be, which the pack check says."""

    local: frozenset[str] = frozenset()
    omarchy: frozenset[str] = frozenset()
    unknown: frozenset[str] = frozenset()
    why_unknown: str = ""
    unrecorded: frozenset[str] = frozenset()  # whether it was built on the machine isn't recorded
    others: tuple[str, ...] = ()  # repositories the server also uses, which no entry covers


class Entries:
    """One release's entries of a pack, and which of them may judge a package."""

    def __init__(self, entries: list, origins: Origins):
        self.origins = origins
        self.by_name: dict[str, list] = {}
        for entry in entries:
            for name in dict.fromkeys(entry.binary_names):
                self.by_name.setdefault(name, []).append(entry)

    def named(self, name: str) -> list:
        """The entries that name it and are for the repository its build is from: Arch's when
        that isn't known (rivals says what Omarchy's would make of it)."""
        naming = self.by_name.get(name)
        if not naming or name in self.origins.local:
            return []
        omarchy = name in self.origins.omarchy
        return [e for e in naming if e.omarchy == omarchy]

    def rivals(self, name: str) -> list:
        """The entries for Omarchy's builds of a package that may be Omarchy's or Arch's."""
        if name not in self.origins.unknown or name in self.origins.local:
            return []
        return [e for e in self.by_name.get(name, ()) if e.omarchy]

    def another(self, name: str) -> str | None:
        """Why no entry can judge a package that one names, when its build is another's: Arch's
        fix is Arch's numbering. (An entry for Omarchy's builds alone says nothing of Arch's.)"""
        if name not in self.by_name or self.named(name):
            return None
        if name in self.origins.local:
            return "built on the machine or installed from a file, not a build the pack covers"
        if name in self.origins.omarchy:
            return "Omarchy's repository has its own build, and the pack covers only Arch's"
        return None

    def untold(self, name: str) -> bool:
        """Whether an entry names it and whose build it is isn't known for certain."""
        origins = self.origins
        return (
            name in self.by_name
            and name not in origins.local
            and (
                name in origins.unknown
                or name in origins.unrecorded
                or bool(origins.others and name not in origins.omarchy)
            )
        )


@dataclass
class Judged:
    key: str  # its item in the snapshot's packages ("name arch")
    name: str
    version: str
    installed: str | None  # ISO time the installed version was installed
    status: str  # VULNERABLE, FIXED or CANT_JUDGE
    fixed: str | None  # the fix it was judged against (the deciding entry's)
    why: str = ""
    # For a fixed package: when the fix arrived, whether that is exact (the
    # package history says so), and whether it arrived as a first install
    # (nothing vulnerable before it).
    fixed_since: str | None = None
    exact: bool = False
    fresh: bool = False
    source: str = "packages"  # Exposure.fix_source, for a time the history only bounds
    # When the history first shows it fixed, if `fixed_since` is earlier, from before the history:
    # what a service's start is compared with, in case the history lacks the fix's own line.
    fix_seen: str | None = None
    by_then: bool = False  # `fixed_since` isn't exact, but the fix surely came no later


@dataclass
class Exposure:
    pack_id: str
    pack_version: int
    likelihood_ratio: float
    release: str | None
    status: str
    packages: list[Judged] = field(default_factory=list)
    window_start: str = ""
    window_end: str | None = None
    exposed_from: str | None = None
    exposed_until: str | None = None  # None while still exposed
    share: float = 0.0  # of the window so far, 0..1
    fixed_at: str | None = None
    fix_time_exact: bool = False  # from the package history, not a last update's time
    removed_at: str | None = None  # a vulnerable package removed in the window, when
    stale: list[dict[str, Any]] = field(default_factory=list)  # processes still on old code
    mitigations: list[Any] = field(default_factory=list)  # checker.packs.mitigation.Judged
    # Installs of the pack's applications (checker.packs.applications.Install)
    applications: list[Any] = field(default_factory=list)
    # True when an install may be missing (a web root's walk was cut short)
    applications_partial: bool = False
    # True when the package listing was collected only in part
    packages_partial: bool = False
    # Web roots cut short where every install near the top was still found
    # (decision 8): an install deeper than INSTALL_DEPTH wouldn't be
    applications_shallow: list[str] = field(default_factory=list)
    # What dated the fix: "packages" (an install or update), "history" (the package history's
    # start: it was fixed or gone before), "unseen" (by then, with no line of its own: an upgrade to
    # another release, rpm's own work, or a history that lacks lines) or "applications" (a version
    # folder's files, plan A.2)
    fix_source: str = "packages"
    # Packages judged as Arch's whose build may be another's (Origins), for a coverage line
    untold: list[str] = field(default_factory=list)
    # The pack's ATT&CK techniques for its threat, for the findings that say the host is or
    # was exposed (not for those that only couldn't judge it)
    attack: list[str] = field(default_factory=list)

    def log_ratio(self) -> float:
        """What this exposure adds to the prior's log-odds (decision D3)."""
        return self.share * math.log(self.likelihood_ratio)


# base-files holds an Ubuntu release's name, so its versions in the package history say when the
# server moved from one release to another. The version each release came out with, and its
# updates' (.N), from Launchpad on 2026-12-29: the first number alone doesn't tell them apart
# (24.10 had 13.3ubuntu6). The releases packs have entries for; any other is unknown.
_BASE_FILES = {"12ubuntu4": "ubuntu:22.04", "13ubuntu10": "ubuntu:24.04",
               "14ubuntu6": "ubuntu:26.04", "14.2ubuntu2": "ubuntu:26.10"}  # fmt: skip
_ALL = "all"  # the architecture of a package that is for all of them
_NAMED_RELEASE = re.compile(r"(?<![0-9])[0-9]{2}\.(?:04|10)(?![0-9])")
# The RHEL family's builds name theirs: 8.0.30-8.el9_9.3, 1-2.module_el9.4.0+1+a.
_RPM_RELEASE = re.compile(r"[._+]el([0-9]{1,2})(?![0-9])")
# What dpkg, rpm and pacman call a package for every architecture.
_ANY_ARCH = ("all", "noarch", "any")
# How far off a line's time can be, when something else says so.
_LINE_OFF = timedelta(hours=26)
# A release upgrade replaces packages shortly before and after base-files.
_UPGRADE_DAY = timedelta(days=1)
# More than this isn't how a server is run, and a log made to be slow to read isn't worth reading:
# past them, the answer is the cautious one.
_MOST_RELEASES, _MOST_RETURNS, _MOST_ASKED = 10, 20, 500


def _shifted(when: datetime | None, by: timedelta) -> datetime | None:
    """A time moved, or None (no limit) past what a date can hold: a log can say year 9999."""
    try:
        return when + by if when is not None else None
    except OverflowError:
        return None


def _next(times: list[datetime], after: datetime) -> list[datetime]:
    """The first of some times, in order, after another, if any."""
    return times[bisect_right(times, after) :][:1]


def _in_words(release: str) -> str:
    """ubuntu:24.04 as a person says it. rhel:9 is Rocky's and AlmaLinux's too."""
    return release.replace("ubuntu:", "Ubuntu ").replace("rhel:", "release ")


def _named(version: str, manager: str) -> set[str]:
    """The releases a version says it was built for."""
    if manager == "rpm":
        return {f"rhel:{int(n)}" for n in _RPM_RELEASE.findall(version)}
    return {f"ubuntu:{r}" for r in _NAMED_RELEASE.findall(version)}


def _number(release: str) -> list[int]:
    """To put a family's releases in order: rhel:10 is after rhel:9."""
    return [int(n) for n in re.findall(r"[0-9]+", release)]


def _base_files_release(version: Any) -> str | None:
    found = re.fullmatch(r"([0-9.]{1,10}ubuntu[0-9]{1,4})(?:\.[0-9]{1,4})?", str(version))
    return _BASE_FILES.get(found.group(1)) if found else None


def _releases(
    history: list[dict[str, Any]], current: str
) -> list[tuple[datetime | None, str | None]]:
    """The Ubuntu releases the server has had, each with when it began (None: before the
    history), oldest first, from base-files' changes (`history` in order of time). A release
    that isn't known is None. Empty when there was no change of release, or the changes don't
    follow on from each other to the release it has now: some are missing, or untrue."""
    periods: list[tuple[datetime | None, str | None]] = []
    change: tuple[Any, Any] | None = None
    for event in history:
        fields = event.get("fields") or {}
        if fields.get("name") != "base-files":
            continue
        before, after = fields.get("previous"), fields.get("version")
        if change == (before, after):
            continue  # dpkg writes the line again when it tries again after being stopped
        if after is None or (change and before != change[1]):
            return []
        change = before, after
        release = _base_files_release(after)
        if not periods:
            # A log that starts with base-files' own install starts with the server's making.
            periods.append((None, release if before is None else _base_files_release(before)))
        if release is None or release != periods[-1][1]:
            periods.append((_time(event.get("time")), release))
    if not 2 <= len(periods) <= _MOST_RELEASES or periods[-1][1] != current:
        return []
    return periods


def _from_the_making(history: list[dict[str, Any]]) -> bool:
    """Whether the history starts with the making of the server (or its image): base-files comes
    for the first time, after nothing but first installs (base-passwd's, in Ubuntu's images).
    Nothing was on this server before that."""
    for event in history:
        fields = event.get("fields") or {}
        if event.get("type") != "package.install" or fields.get("previous"):
            return False
        if fields.get("name") == "base-files":
            return True
    return False


class Lists:
    """A pack's entries for the release a server has now, and for those it had before, to judge
    each version in its history by the release it was installed on. On Ubuntu that takes a known
    change of release; a build of the RHEL family names its own. Otherwise there is only the one
    list."""

    def __init__(
        self,
        now: Entries,
        manager: str,
        other_builds: str,
        history: list[dict[str, Any]] | None = None,
        by_release: dict[str, Entries] | None = None,
        current: str = "",
        moved: datetime | None = None,
        today: datetime | None = None,
    ):
        self.now, self.manager, self.other_builds = now, manager, other_builds
        self.current = current
        self.by_release = by_release or {}
        self.names = {n for e in (now, *self.by_release.values()) for n in e.by_name}
        # The RHEL family's: when the release now had come, at the latest, and whether the history
        # shows that there was one before.
        self.today = today or datetime.now(UTC)
        self.moved = moved or self.today
        self.climbed = manager == "rpm" and any(
            self.crossed(fields.get("version") or fields.get("previous"))
            and (_time(event.get("time")) or self.today) <= self.moved
            for event in history or []
            for fields in (event.get("fields") or {},)
            if fields.get("name") in _RPM_CORE_PACKAGES
        )
        self.periods = _releases(history or [], current) if self.by_release else []
        # Whether the releases known are all it had. A history that starts with another release and
        # shows no change to this one has a part missing.
        self.from_making = _from_the_making(history or [])
        self.made = self.from_making and (
            bool(self.periods)
            or all(
                _base_files_release(fields.get("version")) == current
                for fields in ((event.get("fields") or {}) for event in history or [])
                if fields.get("name") == "base-files"
            )
        )
        self.holes: list[tuple[datetime, datetime]] = []  # _holes(), by when each begins, and
        self.reach: list[datetime] = []  # when the last of them up to each ends
        self.unread: list[tuple[datetime, datetime]] = []  # what no check's history covers
        # The history's lines for what the pack names.
        self.lines = [
            event for event in history or []
            if str((event.get("fields") or {}).get("name")) in self.names
        ]  # fmt: skip
        # When the history says that a package was removed, by name and architecture.
        self.removals: dict[tuple[str, str], list[datetime]] = {}
        for event in self.lines:
            fields, when = event["fields"], _time(event.get("time"))
            if event.get("type") in ("package.remove", "package.purge") and when is not None:
                its = str(fields["name"]), str(fields.get("arch") or "")
                self.removals.setdefault(its, []).append(when)
        # What the earlier collections listed, by name: when, on which release, which version.
        self.listed: dict[str, list[tuple[datetime, str | None, str]]] = {}
        self.seen: dict[str, list[datetime]] = {}  # when they show one vulnerable (lacks())
        self.earlier: list = []
        self.partial: frozenset[datetime] = frozenset()
        # The same, each collection's in order of time, of what the pack names: a package's key,
        # architecture and version, and whether it was vulnerable or couldn't be judged.
        self.checks: list[tuple[datetime, dict[str, list[tuple[str, str, str, bool]]]]] = []
        # When each name and architecture was, and in which version.
        self.bad: dict[tuple[str, str], list[tuple[datetime, str]]] = {}
        self.ended: dict[tuple[str, str | None, str, datetime], datetime | None] = {}  # gone()
        self.asked = 0  # _vulnerable_before, at most _MOST_ASKED times
        self.returns = 0  # of removed packages, over all of them (_MOST_RETURNS)
        self.known: dict[tuple[str | None, str, str], tuple[str, bool]] = {}
        self.standing: dict[tuple[str, str | None], str] = {}
        # When each version of a package came, oldest first; no architecture
        # when the log names none, or it is for all of them.
        self.arrivals: dict[tuple[str, str, str | None], list[datetime]] = {}
        for event in history or [] if self.periods else ():
            fields = event.get("fields") or {}
            when = _time(event.get("time"))
            if when is not None and fields.get("version"):
                arch = None if fields.get("arch") == "all" else fields.get("arch")
                key = str(fields.get("name")), str(fields["version"]), arch
                self.arrivals.setdefault(key, []).append(when)

    def installed(self, name: str, version: str | None) -> str:
        """The standing of the version installed now. Kept, as _answer's are."""
        if (name, version) not in self.standing:
            self.standing[name, version] = _state(
                name, version, self.now, self.manager, self.other_builds
            )
        return self.standing[name, version]

    def on(self, release: str | None, name: str, version: str | None) -> str:
        """A version's standing on a release: by its entries if they name the package, else by
        those for the release now, whose answer for another release's build is the cautious one."""
        own = self.by_release.get(release or "")
        entries = own if own is not None and own.named(name) else self.now
        return _state(name, version, entries, self.manager, self.other_builds)

    def then(self, name: str, arch: str | None, version: str | None, seen: datetime | None) -> str:
        """The standing of a version that was installed at `seen`, by the release the server had
        when it was installed. Around a change of release, or when the version's own install
        isn't in the history, by every release it can have been: one whose entries don't cover
        the version has no say, and the worst answer of the others stands. The release before
        has none either once the change is made, if the new one's entries cover the version."""
        if version is not None and self.manager == "rpm":
            built_for = _named(version, "rpm") & self.by_release.keys()
            return self._worst(name, version, built_for or {self.current})
        if version is None or not self.periods:
            return self.installed(name, version)
        came = self._came(name, arch, version, seen)
        # One that names another release is that release's build, installed early or late.
        named = _named(version, self.manager) & self.by_release.keys()
        first, last = _shifted(came, -_UPGRADE_DAY), _shifted(came or seen, _UPGRADE_DAY)
        possible: list[str | None] = []
        for index, (began, release) in enumerate(self.periods):
            ended = self.periods[index + 1][0] if index + 1 < len(self.periods) else None
            if last is not None and began is not None and began > last:
                continue
            if first is not None and ended is not None and ended < first:
                continue
            if came is not None and began is not None and began <= came:
                if release is not None and self._answer(release, name, version)[1]:
                    possible = []  # installed after the change, and that release's entries cover it
            possible.append(release)
        if None in possible or not possible:
            return self.installed(name, version)
        return self._worst(name, version, named | set(possible))

    def _worst(self, name: str, version: str, releases: Iterable[str | None]) -> str:
        """The worst answer of these releases' entries, of those that cover the version if any."""
        answers = [self._answer(r, name, version) for r in releases]
        covering = [state for state, covers in answers if covers]
        states = set(covering or [state for state, _ in answers])
        for state in (VULNERABLE, CANT_JUDGE, FIXED):
            if state in states:
                return state
        return "absent"

    def left_over(self, name: str, arch: str | None, version: str, now: datetime) -> str | None:
        """The earlier release whose entries call an installed version vulnerable, for one that
        the entries for the release now say nothing of: a package an upgrade left behind. By the
        release the version names, or the history; when neither says which release it is of, any
        earlier one the server can have had. One that came with the release now, or since, wasn't
        left; one from shortly before base-files' change can be either, and isn't cleared. One that
        only can't be judged isn't enough: that is what a build of the release now can look like to
        an earlier one's entries."""
        had = {release for _, release in self.periods}
        older = [
            r
            for r in sorted(self.by_release, key=_number, reverse=True)
            if _number(r) < _number(self.current) and (not self.made or r in had)
            and self._answer(r, name, version)[1]
        ]  # fmt: skip
        vulnerable = [r for r in older if self._answer(r, name, version)[0] == VULNERABLE]
        if not vulnerable:
            return None
        named = _named(version, self.manager)
        if named & set(older):
            return next((r for r in vulnerable if r in named), None)
        if self.current in named or self.manager == "rpm":
            return None  # an rpm that names no earlier release isn't known to be of one
        if self.periods:
            came, began = self._came(name, arch, version, now), self.periods[-1][0]
            if came is not None and began is not None and came >= began:
                return None
            if self.then(name, arch, version, now) == FIXED:
                return None
        return vulnerable[0]

    def look_for_holes(self, history: list, packages: dict, earlier: list, unread: list) -> None:
        """What lacks() goes by."""
        listings = [packages, *(listing for _, listing, _ in earlier)]
        self.holes, self.unread = sorted(_holes(history, listings, self)), unread
        self.reach = list(accumulate((end for _, end in self.holes), max))
        self.earlier = earlier
        for collected, listing, release in earlier:
            for key, item in listing.items():
                one = collected, release, str(item.get("version"))
                self.listed.setdefault(key.split(" ", 1)[0], []).append(one)
        for collected, listing, release in sorted(earlier, key=lambda one: one[0]):
            found: dict[str, list[tuple[str, str, str, bool]]] = {}
            for key, item in listing.items():
                name, arch = (key.split(" ") + [""])[:2]
                if name in self.names and item.get("manager") in (None, self.manager):
                    version = str(item.get("version"))
                    bad = self._answer(release, name, version)[0] in (VULNERABLE, CANT_JUDGE)
                    found.setdefault(name, []).append((key, arch, version, bad))
                    if bad:
                        self.bad.setdefault((name, arch), []).append((collected, version))
            self.checks.append((collected, found))

    def gone(self, name: str, arch: str | None, version: str, after: datetime) -> datetime | None:
        """The first of the earlier collections after `after` that doesn't have a package
        vulnerable, or None: it lists another version, or was read whole and doesn't list it.
        `arch` None or _ALL: any. Of kernels, each version is a package of its own."""
        asked = name, arch, version if name in VERSIONED_PACKAGES else "", after
        if asked in self.ended:
            return self.ended[asked]
        first = None
        for collected, found in self.checks[bisect_right(self.checks, after, key=lambda c: c[0]) :]:
            same = [
                bad for _, its, other, bad in found.get(name, ())
                if (arch in (None, _ALL) or its == arch or its in _ANY_ARCH)
                and (name not in VERSIONED_PACKAGES or other == version)
            ]  # fmt: skip
            if not any(same) and (same or collected not in self.partial):
                first = collected
                break
        self.ended[asked] = first
        return first

    def lacks(self, name: str, start: datetime, since: datetime, when: datetime) -> datetime | None:
        """By when what the history can lack for a package between two times had happened, or None
        if it can't lack a line: something shows a hole in it there (_holes), or an earlier
        collection shows the package vulnerable after the history's start, though the first change
        to it, at `when`, says that it wasn't then. Then it's by that change. Of a time that no
        check's history covers, the end is known: it is read whole from there on."""
        index = bisect_left(self.holes, when, key=lambda hole: hole[0])
        if index and self.reach[index - 1] > since:
            return when
        if name not in self.seen:
            self.seen[name] = [
                collected
                for collected, release, version in self.listed.get(name, ())
                if self.on(release, name, version) in (VULNERABLE, CANT_JUDGE)
            ]
        if any(start < collected < when for collected in self.seen[name]):
            return when
        ends = [end for began, end in self.unread if began < when and end > since]
        return min(when, max(ends)) if ends else None

    def crossed(self, before: Any, after: Any = None) -> bool:
        """Whether an upgrade of the RHEL family, which dnf's history doesn't have, lies between
        two versions it has of a package, or between one and now (`after` None)."""
        if self.manager != "rpm" or not before:
            return False
        built, later = _named(str(before), "rpm"), {self.current}
        if after is not None:
            later = _named(str(after), "rpm")
        return bool(built and later) and max(map(_number, built)) < min(map(_number, later))

    def behind(self, version: Any, came: datetime, moment: datetime) -> bool:
        """Whether an upgrade of the RHEL family had replaced or taken away a version, there since
        `came`, by `moment`. One it left is in the listing, or was removed with a line for it."""
        return self.before_it(version, came) and self.moved <= moment

    def before_it(self, version: Any, came: datetime | None) -> bool:
        """Whether a version, there since `came`, is of an earlier release and was there before the
        upgrade to the release now. A vendor's build for one can be put on a server that never had
        it. So something must show a release before: a core package, an earlier collection, or this
        version from over a day before the first sign of the release now."""
        if came is None or not self.crossed(version):
            return False
        if self.climbed:
            return came <= self.moved
        day_before = _shifted(self.moved, -_UPGRADE_DAY)  # None for a time in year 1
        return day_before is not None and came < day_before

    def unseen(
        self, ends: list, name: str, arch: str | None, version: str, came: datetime,
        by: datetime | None = None,
    ) -> None:  # fmt: skip
        """Adds to `ends` a vulnerable version, there since `came`, that dnf's history has no end
        for: it was gone by `by` (now, if not given), or by the upgrade if that came first."""
        if self.then(name, arch, version, came) not in (VULNERABLE, CANT_JUDGE):
            return
        when = by or self.today
        if self.before_it(version, came):
            when = min(when, self.moved)
        ends.append(Ended(max(came, when), exact=False, source="unseen", name=name))

    def taken(self, name: str, arch: str, after: datetime) -> datetime | None:
        """By when a package that a collection at `after` has was removed, if a line from shortly
        before it says so: the line can be that far off (_LINE_OFF)."""
        times = self.removals.get((name, arch), [])
        index = bisect_right(times, after)
        late = _shifted(times[index - 1], _LINE_OFF) if index else None
        return late if late is not None and late > after else None

    def missed(self, ends: list, history: list, packages: dict, judged: set, whole: bool) -> None:
        """Adds to `ends` each vulnerable version an earlier collection lists that is gone, though
        no line says that it ended after that: root can delete the line, or date it earlier. It
        was gone by the first of these after that collection: the next one that doesn't have it
        (gone()), the next change to a package of its name, the install of what took its place, a
        day and two hours after the last line for it, and the history's start, if nothing is
        missing since. `judged`: what _arrival dates, unless it can have been away between. One that
        it takes for new isn't in it: no line may hide that a collection has it vulnerable."""
        seen: dict[str, tuple[datetime, str, str, str]] = {}  # the last one with it vulnerable
        for collected, found in self.checks:
            for name, listed in found.items():
                for key, arch, version, bad in listed:
                    if bad:
                        seen[key] = collected, name, arch, version
        if not seen:
            return
        last: dict[str, datetime] = {}
        for end in ends:
            last[end.name] = max(last.get(end.name, end.when), end.when)
        changes: dict[str, list[datetime]] = {}
        for event in self.lines:
            if (when := _time(event.get("time"))) is not None:
                changes.setdefault(str(event["fields"]["name"]), []).append(when)
        for times in changes.values():
            times.sort()
        came = self.installs(packages)
        began = _time(history[0].get("time")) if history else None
        gaps = [*self.holes, *self.unread]
        if not whole or (began is not None and any(end > began for _, end in gaps)):
            began = None
        for key, (collected, name, arch, version) in seen.items():
            if name in last and last[name] > collected:
                continue
            by = [self.gone(name, arch, version, collected), self.taken(name, arch, collected)]
            if key in judged and by == [None, None]:
                continue
            by.append(began)
            by.append(_shifted(last.get(name), _LINE_OFF))
            by += self.replaced(name, arch, collected, came)
            if name not in VERSIONED_PACKAGES:  # another kernel says nothing of this one
                by += _next(changes.get(name, []), collected)
            gone = min([when for when in by if when and when > collected] + [self.today])
            if self.before_it(version, collected):
                gone = min(gone, self.moved)
            ends.append(Ended(max(gone, collected), exact=False, source="unseen", name=name))

    def replaced(
        self, name: str, arch: str | None, after: datetime,
        came: dict[str, dict[str, list[datetime]]],
    ) -> list[datetime]:  # fmt: skip
        """When what is there now took a package's place after `after`, if it did: another version,
        or a build for another architecture if one of the two is for all of them. `came`:
        installs(). A kernel takes no other's place."""
        if name in VERSIONED_PACKAGES:
            return []
        places = ("",) if arch in (None, *_ANY_ARCH) else (arch, *_ANY_ARCH)
        times = came.get(name, {})
        return [when for one in places for when in _next(times.get(one, []), after)]

    def installs(self, packages: dict) -> dict[str, dict[str, list[datetime]]]:
        """When each package was installed, in order, by name and then architecture ("": any)."""
        came: dict[str, dict[str, list[datetime]]] = {}
        for key, item in packages.items():
            name, arch = (key.split(" ") + [""])[:2]
            if name in self.names and (when := _time(item.get("installed"))) is not None:
                for one in {arch, ""}:
                    came.setdefault(name, {}).setdefault(one, []).append(when)
        for times in came.values():
            for some in times.values():
                some.sort()
        return came

    def _answer(self, release: str | None, name: str, version: str) -> tuple[str, bool]:
        """on(), and whether the release's own entries cover the version. Kept: a history can
        name one version thousands of times, for as many architectures."""
        key = release, name, version
        if key not in self.known:
            own = self.by_release.get(release or "")
            covers = own is not None and any(_matches(e, version) for e in own.named(name))
            self.known[key] = self.on(release, name, version), covers
        return self.known[key]

    def _came(
        self, name: str, arch: str | None, version: str, seen: datetime | None
    ) -> datetime | None:
        """When a version that was there at `seen` was installed, if the history says."""
        found = []
        for own in {None, None if arch == "all" else arch}:
            times = self.arrivals.get((name, version, own), [])
            index = bisect_right(times, seen) if seen is not None else len(times)
            if index:
                found.append(times[index - 1])
        return max(found, default=None)


# The package that says which release of the RHEL family a server has.
_RPM_RELEASE_PACKAGES = frozenset({"almalinux-release", "redhat-release", "rocky-release"})
# Those whose build is always the server's own release: one of another can't be added to it, as a
# vendor's package for an earlier release can.
_RPM_CORE_PACKAGES = _RPM_RELEASE_PACKAGES | {
    "bash", "coreutils", "dnf", "filesystem", "glibc", "rpm", "systemd",
}  # fmt: skip


def _moved(packages: dict, history: list, earlier: list, current: str, now: datetime) -> datetime:
    """When a server of the RHEL family had come to the release it has now, at the latest: by the
    first sign of it there is. That is an earlier collection made on it, the last install of the
    package that names the release, or, for one of the system's core packages, the install of a
    build of the release now, or the first line for one."""
    named, signs = [], [collected for collected, _, release in earlier if release == current]
    for key, item in packages.items():
        name, came = key.split(" ", 1)[0], _time(item.get("installed"))
        if came is None or item.get("manager") != "rpm":
            continue
        if name in _RPM_RELEASE_PACKAGES:
            named.append(came)
        elif name in _RPM_CORE_PACKAGES and current in _named(str(item.get("version")), "rpm"):
            signs.append(came)
    for event in history:
        fields, when = event.get("fields") or {}, _time(event.get("time"))
        builds = f"{fields.get('previous') or ''} {fields.get('version') or ''}"
        if when and fields.get("name") in _RPM_CORE_PACKAGES and current in _named(builds, "rpm"):
            signs.append(when)
            break
    return min([max(named, default=now), *signs])


def release_of(host: dict[str, Any]) -> tuple[str | None, str | None]:
    """(pack release, package manager) from the snapshot's host facts."""
    os_facts = host.get("os") or {}
    family = FAMILIES.get(str(os_facts.get("id") or "").lower())
    version = str(os_facts.get("version_id") or "")
    if family is not None and family[0] == "arch":
        return family
    if family is None or not version:
        return None, None
    name, manager = family
    if name == "ubuntu":
        return f"ubuntu:{version}", manager
    return f"rhel:{version.split('.')[0]}", manager


def _time(value: Any) -> datetime | None:
    """A time from the evidence, or None: a value out of range (a package
    database an intruder set to the year 30000) is not a time."""
    try:
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(value, UTC)
        parsed = datetime.fromisoformat(str(value))
    except (ValueError, OverflowError, OSError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _unepoched(version: str) -> str:
    head, sep, rest = version.partition(":")
    return rest if sep and head.isdigit() else version


def _matches(entry: Any, version: str) -> bool:
    """An entry's `versions` pattern against the installed version, with or
    without its epoch (packs write versions as vendors show them)."""
    if entry.versions is None:
        return True
    return any(fnmatch.fnmatchcase(v, entry.versions) for v in (version, _unepoched(version)))


# The vendor's own mark in a version: an entry without a `versions` pattern
# vouches as fixed only for a build that carries the same mark as its fix
# (a Remi or Sury build that sorts above the vendor's fix is someone else's
# numbering: "can't judge" unless an entry with a pattern covers it).
_VENDOR_MARKS = (re.compile(r"ubuntu"), re.compile(r"\.el\d+"))
# From the start of a run of digits only: the same matches, as a later start in
# a run never matches first, without each digit of a long run with no "."
# scanning the rest of it (GHSA-385g-frwq-wq4j).
_PROGRAM_VERSION = re.compile(r"(?<!\d)\d+\.\d+")


def _vendor_mark(fixed: str) -> re.Pattern | None:
    return next((m for m in _VENDOR_MARKS if m.search(fixed)), None)


def judge(
    pack: Pack,
    host: dict[str, Any],
    packages: dict[str, dict[str, Any]],
    processes: list[dict[str, Any]],
    now: datetime,
    complete: bool = True,
    history: list[dict[str, Any]] | None = None,
    earlier: list[tuple[datetime, dict[str, dict[str, Any]], str | None]] | None = None,
    history_complete: bool = False,
    web: Any = None,
    origins: Origins | None = None,
    unread: dict[str, list[tuple[datetime, datetime]]] | None = None,
    partial: Iterable[datetime] = (),
) -> Exposure:
    """The exposure of one host to one pack: its packages (_judge_packages)
    and, for a pack with applications, their installs in the web roots
    (`web`, a checker.packs.applications.WebEvidence; plan A.2). The host
    is exposed through either: the worse status, and the longer exposure."""
    if not pack.exposure.applications:
        return _judge_packages(
            pack, host, packages, processes, now, complete, history, earlier, history_complete,
            origins, unread, partial,
        )  # fmt: skip
    from checker.packs.applications import WebEvidence

    found = _judge_packages(
        pack, host, packages, processes, now, complete, history, earlier, history_complete,
        origins, unread, partial,
    )  # fmt: skip
    uncovered = found.status if found.status in (NOT_COVERED, UNKNOWN_RELEASE) else None
    if not pack.exposure.packages or uncovered:
        found.status = NOT_AFFECTED  # the applications don't depend on the release
    _judge_applications(found, pack, web or WebEvidence({}, False), now)
    if uncovered and pack.exposure.packages and found.status == NOT_AFFECTED:
        found.status = uncovered  # nothing found: the release gap still stands
    return found


def _judge_packages(
    pack: Pack,
    host: dict[str, Any],
    packages: dict[str, dict[str, Any]],
    processes: list[dict[str, Any]],
    now: datetime,
    complete: bool = True,
    history: list[dict[str, Any]] | None = None,
    earlier: list[tuple[datetime, dict[str, dict[str, Any]], str | None]] | None = None,
    history_complete: bool = False,
    origins: Origins | None = None,
    unread: dict[str, list[tuple[datetime, datetime]]] | None = None,
    partial: Iterable[datetime] = (),
) -> Exposure:
    """The exposure of one host (its host facts, installed packages, and
    live processes, as collected at `now`) to one pack. `complete`: the
    package listing was collected whole; when it wasn't, finding nothing
    vulnerable proves nothing. `history`: the package changes the evidence
    holds ({"time", "type": "package.<action>", "fields"}), which date a
    fix exactly; `history_complete`: it was read whole (only then does a
    first install mean nothing was there before); `earlier`: earlier
    collections' package listings, with when they were collected and the
    release the server had then (release_of), which bound it. `origins`: whose
    builds a pacman machine's packages are. `unread`: times each manager's `history` doesn't cover,
    though it has lines from before them (checker/package_log.py). `partial`:
    when those of `earlier` were collected that weren't read whole, so that a package missing from
    one may have been there."""
    now = now if now.tzinfo else now.replace(tzinfo=UTC)
    window = pack.exposure
    start = window.window_start
    end = min(window.window_end, now) if window.window_end else now
    found = Exposure(
        pack.id,
        pack.version,
        window.likelihood_ratio,
        None,
        UNKNOWN_RELEASE,
        window_start=start.isoformat(),
        window_end=window.window_end.isoformat() if window.window_end else None,
        attack=list(pack.attack),
    )
    release, manager = release_of(host)
    found.release = release or str((host.get("os") or {}).get("id") or "unknown")
    if release is None:
        return found
    covering = [e for e in window.packages if e.release == release]
    if not covering:
        found.status = NOT_COVERED
        return found
    # pacman's records say nothing of dpkg's or rpm's packages, whatever else is on the host.
    entries = Entries(covering, origins if origins and manager == "pacman" else Origins())
    met = {str((h.get("fields") or {}).get("name")) for h in history or []}
    met |= {key.split(" ", 1)[0] for listing in (packages, *(x for _, x, _ in earlier or []))
            for key, item in listing.items() if item.get("manager") == manager}  # fmt: skip
    found.untold = sorted(n for n in entries.by_name if n in met and entries.untold(n))
    history = sorted(
        (h for h in history or [] if _time(h.get("time"))
         and (h.get("fields") or {}).get("manager") in (None, manager)),
        key=lambda h: h["time"],
    )  # fmt: skip
    other_builds = window.other_builds
    by_release: dict[str, list] = {}
    family = release.partition(":")[0] + ":"
    for entry in window.packages if family in ("ubuntu:", "rhel:") else ():
        if entry.release.startswith(family):
            by_release.setdefault(entry.release, []).append(entry)
    lists = Lists(
        entries, manager, other_builds, history,
        {r: Entries(e, Origins()) for r, e in by_release.items()}, release,
        _moved(packages, history, earlier or [], release, now) if manager == "rpm" else None, now,
    )  # fmt: skip
    if manager == "rpm" and any(r and _number(r) < _number(release) for _, _, r in earlier or []):
        lists.climbed = True
    lists.partial = frozenset(partial)
    lists.look_for_holes(history, packages, earlier or [], (unread or {}).get(lists.manager, []))
    for key, item in sorted(packages.items()):
        name = key.split(" ", 1)[0]
        version = str(item.get("version"))
        if item.get("manager") != manager:
            continue
        named = entries.named(name)
        matching = [e for e in named if _matches(e, version)]
        installed = _time(item.get("installed"))
        if why := entries.another(name):
            found.packages.append(
                Judged(key, name, version[:100], installed.isoformat() if installed else None,
                       CANT_JUDGE, None, why)
            )  # fmt: skip
        if named and not matching and window.other_builds == "cant_judge":
            found.packages.append(
                Judged(key, name, version[:100], installed.isoformat() if installed else None,
                       CANT_JUDGE, None, "a build from a repository the pack doesn't cover")
            )  # fmt: skip
        judged = _judge_one(key, name, version, installed, matching, manager) if matching else None
        judged = _with_rivals(judged, entries, key, name, version, installed, manager)
        if not named or (not matching and window.other_builds != "cant_judge"):
            arch = key.partition(" ")[2] or None
            if by_release and (release_then := lists.left_over(name, arch, version, now)):
                judged = Judged(
                    key, name, version[:100], installed.isoformat() if installed else None,
                    CANT_JUDGE, None,
                    (f"a build for {_in_words(release_then)}," if manager == "rpm"  # by its name
                     else f"left from {_in_words(release_then)},")
                    + " where the pack calls it vulnerable;"
                    f" the pack says nothing of it on {_in_words(release)}",
                )  # fmt: skip
        if judged is not None:
            found.packages.append(judged)
    statuses = {p.status for p in found.packages}
    fixed = [p for p in found.packages if p.status == FIXED]
    for package in fixed:
        _arrival(package, history, earlier or [], lists, history_complete)
    # A package that was vulnerable in the window exposed the host until it was removed or fixed,
    # whatever is installed now.
    dated = {p.key for p in found.packages if not p.fresh}
    ended = _ended(history, lists, start, packages, dated, history_complete)
    if not statuses and complete:
        if ended is not None:
            # Not installed now, but a vulnerable version was until then.
            found.status = FIXED
            _say_ended(found, ended)
            if end > start:
                until = min(ended.when, end)
                found.exposed_from, found.exposed_until = start.isoformat(), until.isoformat()
                found.share = (until - start).total_seconds() / (end - start).total_seconds()
            return found
    if VULNERABLE in statuses:
        found.status = VULNERABLE
    elif CANT_JUDGE in statuses or not complete:
        # A listing collected only in part could hide a vulnerable package.
        found.status = CANT_JUDGE
        found.packages_partial = not complete
    elif FIXED in statuses:
        found.status = FIXED
    else:
        found.status = NOT_AFFECTED
        return found
    # Every fixed package's time is needed: one unknown is a fix at an
    # unknown time. A package first installed already fixed, with nothing
    # vulnerable before it, extends no exposure.
    counted = [p for p in fixed if not p.fresh]
    times = [_time(p.fixed_since) for p in counted]
    fixed_at = max(times) if times and None not in times else (None if times else start)
    # One fixed earlier, at the latest, doesn't make the last one's own time less exact.
    exact = bool(counted) and all(
        p.exact or (p.by_then and _time(p.fixed_since) != fixed_at) for p in counted
    )
    found.fixed_at = fixed_at.isoformat() if fixed_at and fixed_at != start else None
    found.fix_time_exact = exact
    for package in counted:
        if package.source != "packages" and _time(package.fixed_since) == fixed_at:
            found.fix_source = package.source
    if ended is not None and fixed_at is not None and ended.when > fixed_at:
        fixed_at = ended.when
        _say_ended(found, ended)
    if fixed and found.status in (FIXED, CANT_JUDGE):
        # Old code: a service started before its fix arrived (_fix_time).
        found.stale = _stale(window, processes, fixed)
    if end <= start:
        return found  # the window hasn't opened yet at collection time
    span = (end - start).total_seconds()
    if found.status in (VULNERABLE, CANT_JUDGE) or fixed_at is None or found.stale:
        # Vulnerable, unknown, or a service still on the old code: exposed
        # through the window so far.
        found.exposed_from, found.share = start.isoformat(), 1.0
        return found
    if fixed_at > start:
        until = min(fixed_at, end)
        found.exposed_from, found.exposed_until = start.isoformat(), until.isoformat()
        found.share = min(1.0, (until - start).total_seconds() / span)
    return found


def _say_ended(found: Exposure, ended: Ended) -> None:
    found.fixed_at, found.fix_time_exact = ended.when.isoformat(), ended.exact
    found.removed_at = found.fixed_at if ended.removed else None
    found.fix_source = ended.source


_ORDER = (VULNERABLE, CANT_JUDGE, FIXED, NOT_AFFECTED)


def _judge_applications(found: Exposure, pack: Pack, web: Any, now: datetime) -> None:
    """Adds the pack's applications to `found` (checker.packs.applications):
    the worse status of packages and installs, and the longer exposure."""
    from checker.packs.applications import judge_installs, shallow_roots

    now = now if now.tzinfo else now.replace(tzinfo=UTC)
    window = pack.exposure
    start = window.window_start
    end = min(window.window_end, now) if window.window_end else now
    installs, partial = judge_installs(list(window.applications), web)
    found.applications, found.applications_partial = installs, partial
    folders = sorted({a.folder for a in window.applications})
    found.applications_shallow = [] if partial else shallow_roots(web, folders)
    statuses = {i.status for i in installs}
    if VULNERABLE in statuses:
        status = VULNERABLE
    elif CANT_JUDGE in statuses or partial:
        status = CANT_JUDGE  # never decided from a partial list
    elif FIXED in statuses:
        status = FIXED
    else:
        return  # no install: the packages decide
    if _ORDER.index(status) < _ORDER.index(found.status):
        found.status = status
    if end <= start:
        return
    span = (end - start).total_seconds()
    fixed = [i for i in installs if i.status == FIXED]
    times = [_time(i.fixed_since) for i in fixed]
    fixed_at = None
    if status != FIXED or None in times:
        share, until = 1.0, None  # exposed through the window so far
    else:
        fixed_at = max(times)  # type: ignore[type-var]
        if fixed_at <= start:
            return  # fixed before the window opened
        until = min(fixed_at, end)
        share = min(1.0, (until - start).total_seconds() / span)
    if share > found.share or (share == found.share and until is None):
        found.share = share
        found.exposed_from = start.isoformat()
        found.exposed_until = until.isoformat() if until else None
        found.fix_source = "applications"
        if fixed_at is not None:
            found.fixed_at, found.fix_time_exact = fixed_at.isoformat(), False
            found.removed_at = None


def _state(
    name: str, version: str | None, entries: Entries, manager: str, other_builds: str
) -> str:
    """A version's standing against the pack: VULNERABLE, FIXED, CANT_JUDGE,
    or "absent" (removed, or not a version any entry covers, unless the pack
    counts such a build as one it can't judge)."""
    if version is None:
        return "absent"
    named = entries.named(name)
    if entries.another(name):
        return CANT_JUDGE
    matching = [e for e in named if _matches(e, version)]
    if not matching and named and other_builds == "cant_judge":
        return CANT_JUDGE
    judged = _judge_one("", name, version, None, matching, manager) if matching else None
    judged = _with_rivals(judged, entries, "", name, version, None, manager)
    return judged.status if judged is not None else "absent"


def _with_rivals(
    judged: Judged | None,
    entries: Entries,
    key: str,
    name: str,
    version: str,
    installed: datetime | None,
    manager: str,
) -> Judged | None:
    """A package judged as Arch's (`judged`, None when no entry for Arch's builds covers it),
    against the entries for Omarchy's builds too when it may be one of those: only an answer
    both give stands, or fixed for Omarchy's when no entry covers Arch's."""
    matching = [e for e in entries.rivals(name) if _matches(e, version)]
    if not matching:
        return judged
    rival = _judge_one(key, name, version, installed, matching, manager)
    if judged is None and rival.status == FIXED:
        return rival
    if judged is not None and judged.status in (rival.status, CANT_JUDGE):
        return judged
    why = "whether it's Omarchy's own build or Arch's isn't known, and the answer depends on it"
    return Judged(
        key, name, version[:100], installed.isoformat() if installed else None, CANT_JUDGE,
        rival.fixed, why,
    )  # fmt: skip


def _events(history: list[dict[str, Any]], name: str, arch: str | None) -> list[dict[str, Any]]:
    return [
        h
        for h in history
        if (h.get("fields") or {}).get("name") == name
        and (arch is None or (h.get("fields") or {}).get("arch") in (None, arch, "all", "noarch"))
    ]


def _all_events(history: list[dict[str, Any]], name: str, arch: str | None) -> list[dict[str, Any]]:
    """_events(), and those of the name's single architectures before them, if the first of its own
    is one for all of them that took their place."""
    own = _events(history, name, arch)
    first = (own[0].get("fields") or {}) if own else {}
    if first.get("arch") not in ("all", "noarch") or not first.get("previous"):
        return own
    before = []
    for event in _events(history, name, None):
        if event is own[0]:
            break
        before.append(event)
    return before + own


def _uncertain(event: dict[str, Any]) -> bool:
    fields = event.get("fields") or {}
    return bool(fields.get("time_uncertain") or fields.get("zone_assumed"))


def _arrival(
    package: Judged,
    history: list,
    earlier: list,
    lists: Lists,
    complete: bool,
) -> None:
    """When a fixed package's fix arrived. The package history dates it: the
    change into a fixed version after which it stayed fixed (a change whose
    `previous` was still vulnerable starts it again: a retried upgrade).
    Removing it while fixed doesn't start it again, unless the history isn't
    whole, or something the pack covers was there vulnerable, under any name,
    when it came back. If the first change says that the fix, or the removal
    of what was there, came before the history, that is when it starts
    (_by_the_start).

    The time is exact only if all of these hold:
    - The change replaced a version that isn't known to have been fixed. In
      dnf's history, it names the version, or the history has it.
    - The last change found is to the version installed now. Otherwise changes
      are missing, unless an upgrade of the RHEL family brought that version:
      dnf's history doesn't have those.
    - The change's own time is certain.

    A first install of a fixed version extends no exposure only if the history
    is whole and shows nothing vulnerable before it, under any name. Without
    the history, the last install or update is the latest it can have been,
    earlier if an earlier collection had this very version. But not from before the last time the
    history or an earlier collection has a vulnerable one: root can set a package's own install
    time back. Then it's by the first collection since that has this version (John, 2027-01-01).
    Nor is a line believed that says it was fixed before a collection that has a vulnerable one,
    or, if it's within _LINE_OFF of it, only as by then."""
    parts = package.key.split(" ")
    arch = parts[1] if len(parts) > 1 else None
    since, left, last, last_at = None, None, None, None
    source = "packages"  # of `since`: "unseen" if the fix came by then, without a line of its own
    already = False  # fixed at the first change
    exposed = None  # the last time the history says that it was vulnerable
    seen = None  # and that an earlier collection does
    events = _all_events(history, package.name, arch)
    own = len(events) == len(_events(history, package.name, arch))
    for event in events:
        fields = event.get("fields") or {}
        version, when = fields.get("version"), _time(event.get("time"))
        # The version installed now is judged as it was above, whenever it came.
        now = (
            lists.installed(package.name, version)
            if version == package.version
            else lists.then(package.name, arch, version, when)
        )
        previous = fields.get("previous")
        if event.get("type") == "package.reinstall":
            previous = previous or version  # it was there already
        before = lists.then(package.name, arch, previous, when)
        # Installed under another architecture, or with a line missing.
        elsewhere = last is None and version and event.get("type") != "package.install"
        unsaid = not previous and (
            lists.crossed(last, version) or (lists.manager == "rpm" and bool(elsewhere))
        )
        if unsaid:
            since = None  # what was there isn't known: for all that is, vulnerable
        elif lists.crossed(last, version):
            if since is None and before == FIXED and when is not None:
                # It came fixed, with the upgrade if that was between the two.
                by = min(when, lists.moved) if lists.before_it(last, last_at) else when
                since = event | {"time": by.isoformat(), "type": "package.upgrade"}
                source = "unseen"
        last, last_at = version, when
        if when is not None and (
            (version is not None and now != FIXED) or before in (VULNERABLE, CANT_JUDGE)
        ):
            exposed = when
        if event is events[0]:
            # An install that names a version found only the settings of one removed before.
            removed = event.get("type") == "package.install" and bool(previous)
            already = removed or (before == FIXED and event.get("type") != "package.install")
        if version is None and before == FIXED:
            left = left or when
            if event is events[0] and event.get("type") == "package.remove":
                since = event  # it was fixed already: kept if it comes back, on the same terms
        elif now != FIXED:
            since, left = None, None
        else:
            lists.returns += left is not None
            if (
                since is None
                or before in (VULNERABLE, CANT_JUDGE)
                or (left and lists.returns > _MOST_RETURNS)
                or (left and not complete)
                or (left and _vulnerable_before(lists, event["time"]))
            ):
                source = "unseen" if unsaid or before == FIXED else "packages"
                since = event
            left = None
    final = (events[-1].get("fields") or {}).get("version") if events else None
    came = _time(package.installed)
    brought = (  # by the upgrade itself, as far as can be told
        complete
        and lists.crossed(final, package.version)
        and came is not None
        and came - lists.moved <= _UPGRADE_DAY
    )
    for collected, listing, release in earlier:
        before = (listing.get(package.key) or {}).get("version")
        if before in (None, package.version):
            continue
        if lists.on(release, package.name, str(before)) in (VULNERABLE, CANT_JUDGE):
            seen = max(seen or collected, collected)
    # Once it was fixed it stayed so, as far as the history says: any later listing will do.
    fixed_by = [
        collected
        for collected, listing, release in earlier
        if seen and complete and collected > max(seen, exposed or seen)
        and (item := listing.get(package.key))
        and lists.on(release, package.name, str(item.get("version"))) == FIXED
    ]  # fmt: skip
    if seen and since is not None and (when := _time(since["time"])) and when <= seen:
        # The line says that it was fixed when a check found it vulnerable. It can be hours off:
        # the server's zone wasn't known, or dnf gives the time a long update began. Not if the
        # package's own install time is too late for even its last line.
        late, last_by = _shifted(when, _LINE_OFF), _shifted(last_at, _LINE_OFF)
        explained = final == package.version and not (came and last_by and came > last_by)
        if late and late > seen and explained:
            by = min([late, *fixed_by, *([came] if came and came > seen else []), lists.today])
            since = since | {"time": by.isoformat()}
            since["fields"] = (since.get("fields") or {}) | {"time_uncertain": True}
        else:
            since = None
    if since is not None and (final == package.version or brought):
        package.fixed_since = since["time"]
        package.source = source
        package.exact = source == "packages" and not _uncertain(since)
        if already and complete and since is events[0]:
            by, package.source, _ = _by_the_start(package.name, since, history, lists)
            package.fix_seen = since["time"]
            package.fixed_since, package.exact = by.isoformat(), False
            package.by_then = not _uncertain(since) and not _uncertain(history[0])
            return
        package.fresh = (
            complete
            and own  # another architecture's first install says nothing of this one's
            and since.get("type") == "package.install"
            and not (since.get("fields") or {}).get("previous")
            and not _vulnerable_before(lists, since["time"])
        )
        return
    latest = _time(package.installed)
    if _side_by_side(package.name):
        exposed = None  # another version's line says nothing of this one's
    exposed = max(filter(None, (exposed, seen)), default=None)
    if exposed is not None and latest is not None and latest < exposed:
        latest = (_time(since["time"]) if since is not None else None) or lists.today
    for collected, listing, _ in earlier:
        before = (listing.get(package.key) or {}).get("version")
        # Only this very version: one changed since could have been
        # downgraded and fixed again in between.
        if before == package.version and lists.installed(package.name, before) == FIXED:
            if (latest is None or collected < latest) and not (exposed and collected < exposed):
                latest = collected
    if fixed_by and (latest is None or min(fixed_by) < latest):
        latest = min(fixed_by)
    package.fixed_since = latest.isoformat() if latest else None


def _by_the_start(
    name: str, first: dict[str, Any], history: list, lists: Lists, complete: bool = True
) -> tuple[datetime, str, bool]:
    """When a package was fixed or gone, at the latest, if its first change (`first`) says that it
    was before the history starts: by then. On the RHEL family, when an upgrade brought the version
    replaced, if that was later: what was there before the upgrade isn't known. But only by that
    first change if the history can lack a line: a part of it is missing, Lists.lacks says so, or
    it starts with the server's making, and so should have the package's install.

    Also how that is known (Exposure.fix_source), and whether the history can lack a line."""
    # The history here has only lines with a time.
    start, when = (_time(event["time"]) or lists.today for event in (history[0], first))
    since = start
    replaced = (first.get("fields") or {}).get("previous")
    if lists.manager == "rpm" and not lists.crossed(replaced):
        since = min(when, max(start, lists.moved))
    if not complete or lists.from_making:
        return when, "unseen", True
    by = lists.lacks(name, start, since, when)
    if by is not None:
        return by, "unseen", True
    return since, "history" if since == start else "unseen", False


def _side_by_side(name: str) -> bool:
    """Whether several versions of a package can be installed at once, so that its changes don't
    follow from one another: any kernel, as other repositories have their own (kernel-ml)."""
    return name in VERSIONED_PACKAGES or name.startswith("kernel-")


def _holes(history: list, listings: list, lists: Lists) -> list[tuple[datetime, datetime]]:
    """The times between which the package history lacks a line, by what else the evidence says,
    though all of it there is was read: a log that was emptied or lost, or an rpm put on without
    dnf. Either a change didn't replace the version its package's last one left, or a listing, this
    collection's or an earlier one's, says that a package was installed at a time that has no line
    for it, give or take a day (dpkg's log is in local time).
    What an upgrade of the RHEL family did, in its day, isn't one: _by_the_start knows of it."""
    found: list[tuple[datetime, datetime]] = []
    last: dict[tuple[str, str | None], tuple[str | None, str | None, datetime]] = {}
    lines: dict[str, list[datetime]] = {}
    for event in history:
        fields, when = event.get("fields") or {}, _time(event.get("time"))
        name, kind = str(fields.get("name")), event.get("type")
        if when is None or _side_by_side(name):
            continue
        lines.setdefault(name, []).append(when)
        version, previous = fields.get("version"), fields.get("previous")
        if kind == "package.reinstall":
            previous = previous or version
        key = name, fields.get("arch")
        if previous and key in last and kind not in ("package.install", "package.purge"):
            left, before, at = last[key]
            # An update that failed is made again: it replaces the same version as the last did.
            if previous not in (left, before) and not lists.crossed(left, previous):
                found.append((at, when))
        elif kind == "package.install" and not previous and key in last:
            left, _, at = last[key]
            # A second install, with no line for what took the first away.
            if left and left != version and not lists.crossed(left, version):
                found.append((at, when))
        last[key] = version, previous, when
    installs = {
        (key.split(" ", 1)[0], _time(item.get("installed")))
        for listing in listings
        for key, item in listing.items()
        if item.get("manager") == lists.manager
    }
    for name, came in installs:
        if came is None or _side_by_side(name):
            continue
        # The difference, as a listing's time can be too late to add a day to.
        if lists.climbed and timedelta(0) <= came - lists.moved <= _UPGRADE_DAY:
            continue
        times = lines.get(name, [])
        index = bisect_right(times, came)
        if not any(abs(t - came) <= _UPGRADE_DAY for t in times[max(0, index - 1) : index + 1]):
            found.append((came, came))
    return found


def _vulnerable_before(lists: Lists, when: str) -> bool:
    """Whether anything the pack covers was still vulnerable (or couldn't be
    judged) just before `when`: the last change before it, under any name
    (dnf's obsoletes replace one name with another), left such a version
    installed; or an earlier collection listed one that didn't change since,
    as far as the later ones say.
    (When one stopped being vulnerable before then is _ended's to say, or
    _arrival's.) Each architecture's package is its own."""
    moment = _time(when)
    lists.asked += 1
    if moment is None or lists.asked > _MOST_ASKED:
        return True
    last: dict[str, dict[str | None, tuple[Any, datetime]]] = {}
    for event in lists.lines:
        at = _time(event.get("time"))
        if at is None or at >= moment:
            continue
        fields = event.get("fields") or {}
        arch = _ALL if fields.get("arch") in ("all", "noarch") else fields.get("arch")
        kept = last.setdefault(str(fields.get("name")), {})
        if arch == _ALL:
            kept.clear()  # one for every architecture takes the place of any other
        elif arch is not None:
            kept.pop(_ALL, None)
        kept[arch] = fields.get("version"), at
    for name, kept in last.items():
        for arch, (version, at) in kept.items():
            if lists.behind(version, at, moment):
                continue
            if version and lists.then(name, arch, str(version), at) in (VULNERABLE, CANT_JUDGE):
                return True
    for (name, arch), times in lists.bad.items():
        index = bisect_left(times, moment, key=lambda one: one[0])
        if not index:
            continue
        collected, version = times[index - 1]  # the last one before: it says all the others do
        changes = last.get(name, {})
        both = (arch, None, _ALL) if arch not in ("all", "noarch") else tuple(changes)
        if any(a in changes and changes[a][1] > collected for a in both):
            continue  # judged above, by what the change left
        if lists.behind(version, collected, moment):
            continue
        gone = lists.gone(name, arch, version, collected), lists.taken(name, arch, collected)
        if not any(when and when < moment for when in gone):
            return True
    return False


@dataclass(frozen=True)
class Ended:
    """When a package stopped being vulnerable."""

    when: datetime
    exact: bool = True
    removed: bool = True  # it was taken away; else fixed
    source: str = "packages"  # Exposure.fix_source
    name: str = ""


# The versions the history last said were installed, and since when, by name and architecture.
# By name, then by architecture, and by version too for packages installed side by side.
Kept = dict[str, dict[tuple[str | None, str | None], tuple[str, datetime]]]


def _ended(
    history: list, lists: Lists, start: datetime, packages: dict, judged: set[str], complete: bool
) -> Ended | None:
    """The last time, in the window, that a package stopped being vulnerable, by the package
    history: it was removed, or fixed (whether or not it was removed later). For those installed
    now (`packages`, the listing; `judged`, those the pack has an answer for),
    _arrival says the same or later.

    A purge after the removal takes only the settings left behind, though dpkg names the version
    again; an install names the version whose settings it finds. When that is the first the
    history says of a package, and the version was vulnerable, it was gone at the latest when the
    history starts, or, if that can lack a line, by then (_by_the_start). That doesn't count when
    the history starts with the server's making: it was never on this server before. So it is with
    one that isn't installed now and was already fixed at its first change, if the server was
    upgraded to another release, or the history can lack a line.

    In a collection of dnf's history from before 0.3.14, an update doesn't name the version before.
    That is the one the history last said was installed; if it said nothing of one, or an upgrade
    to another release came between, it is taken to have been vulnerable, as _arrival does. dnf's
    history has no line for what such an upgrade did, or rpm by itself: a vulnerable version that
    went without one counts until the latest it can have been there (Lists.unseen). So does, until
    the upgrade, what a package was before it that is first named after it, fixed, and is gone.
    And a vulnerable one that an earlier collection lists, if no line ends it after that."""
    ends: list[Ended] = []
    gone: set[tuple[Any, Any]] = set()
    met: set[tuple[Any, Any]] = set()
    installed = [k for k, item in packages.items() if item.get("manager") == lists.manager]
    here = {tuple((key.split(" ") + [""])[:2]) for key in installed}
    names = {name for name, _ in here}
    made = complete and lists.from_making
    last: Kept = {}
    for event, before in ((e, b) for e in history for b in _before(e, last, lists, ends)):
        fields = event.get("fields") or {}
        name, arch = str(fields.get("name")), fields.get("arch")
        key, when, kind = (name, arch), _time(event.get("time")), event.get("type")
        # The first the history says of it, and of a version before that.
        away, first = key in gone, key not in met and bool(fields.get("previous"))
        met.add(key)
        if fields.get("version") is not None:
            gone.discard(key)
        elif kind in ("package.remove", "package.purge"):
            gone.add(key)
        else:
            continue
        if when is None:
            continue
        if not before:
            # dpkg's and pacman's logs always name the version an update replaced.
            now = fields.get("version") if lists.manager == "rpm" else None
            if now and kind == "package.upgrade" and lists.then(name, arch, now, when) == FIXED:
                ends.append(Ended(when, exact=False, removed=False, name=name))
            continue
        there = lists.then(name, arch, str(before), when)
        if kind == "package.install" or (kind == "package.purge" and (away or first)):
            if first and not made and there in (VULNERABLE, CANT_JUDGE):
                by, source, _ = _by_the_start(name, event, history, lists, complete)
                ends.append(Ended(by, exact=False, removed=False, source=source, name=name))
        elif there in (VULNERABLE, CANT_JUDGE):
            # Fixed, or changed for another vulnerable one, whose end is a later change.
            removed = fields.get("version") is None
            exact = removed or (complete and not _uncertain(event))
            ends.append(Ended(when, exact, removed, name=name))
        elif there == "absent" and kind == "package.remove":
            # As it was judged while installed: left from an earlier release, vulnerable there.
            if lists.left_over(name, arch, str(before), when):
                ends.append(Ended(when, name=name))
        elif there == FIXED and first and not _is_here(name, arch, here, names):
            by, source, lacking = _by_the_start(name, event, history, lists, complete)
            if lacking or lists.periods or lists.climbed or lists.crossed(before):
                ends.append(Ended(by, exact=False, removed=False, source=source, name=name))
    came = lists.installs(packages)
    for name, kept in last.items():
        for (arch, _), (version, when) in kept.items():
            if name in VERSIONED_PACKAGES:
                listed = f"{name} {arch} {version}" in installed
            else:
                listed = _is_here(name, arch, here, names)
            if not listed:
                by = [lists.gone(name, arch, version, when)]
                by += lists.replaced(name, arch, when, came)
                lists.unseen(ends, name, arch, version, when, min(filter(None, by), default=None))
    lists.missed(ends, history, packages, judged, complete)
    return max((e for e in ends if e.when > start), key=lambda e: e.when, default=None)


def _before(event: dict[str, Any], last: Kept, lists: Lists, ends: list) -> list[str | None]:
    """The version, or versions, a change took the place of, None for one not known: as the
    history has it, or else those it last said were installed (`last`, which this keeps up). What
    went before the change without a line of its own goes to `ends`. Only dnf's history needs it."""
    fields, when = event.get("fields") or {}, _time(event.get("time"))
    name, version, given = str(fields.get("name")), fields.get("version"), fields.get("previous")
    if lists.manager != "rpm" or name not in lists.names or when is None:
        return [given]
    again = event.get("type") == "package.reinstall"
    if again:
        given = given or version
    arch = _ALL if fields.get("arch") in ("all", "noarch") else fields.get("arch")
    kept = last.setdefault(name, {})
    beside = name in VERSIONED_PACKAGES  # kernels: one is installed, or removed, beside others
    # One for every architecture takes the place of any other, and any other of that one.
    if arch in (None, _ALL) and not beside:
        places = list(kept)
    else:
        which = str(given) if beside else None
        places = [key for key in {(a, which) for a in (None, _ALL, arch)} if key in kept]
    found: list[str | None] = []
    for place in sorted(places, key=str):
        before, came = kept[place]
        if version is None and given and before != given:
            # Another version was removed. An older one was there beside this, which stays.
            if place[0] != arch or not _older(before, given):
                continue
        del kept[place]
        if event.get("type") == "package.install" or (
            before != given if given else lists.crossed(before, version)
        ):
            lists.unseen(ends, name, place[0], before, came, when)
            found.append(None)
        else:
            found.append(before)
    if version:
        kept[arch, str(version) if beside else None] = str(version), when
    if again:
        return []  # the same version: nothing ended
    return [given] if given else [*dict.fromkeys(found)] or [None]


def _older(a: str, b: str) -> bool:
    """Whether rpm version `a` is known to be older than `b`."""
    try:
        return compare("rpm", a, b) < 0
    except VersionError:
        return False


def _is_here(name: str, arch: Any, here: set, names: set) -> bool:
    """Whether an event is of a package installed now, as _events has it."""
    return name in names if arch in (None, "all") else (name, arch) in here


def _fix_time(names: set[str], fixed: list[Judged]) -> datetime | None:
    """When the fix a program runs on arrived: the newest of the fixed
    packages, leaving out only those naming another version than the program
    does (php-fpm8.3 and php8.4-fpm: 8.4's fix says nothing of 8.3's workers).
    A library naming no version stays: it may be what carried the fix. With
    none left, all count, erring toward old code. None when one of those
    times isn't known."""
    versions = {v for n in names for v in _PROGRAM_VERSION.findall(n)}

    def may_carry(package: Judged) -> bool:
        named = set(_PROGRAM_VERSION.findall(package.name))
        return not versions or not named or bool(named & versions)

    carrying = [p for p in fixed if may_carry(p)] or fixed
    times = [_time(p.fix_seen or p.fixed_since) for p in carrying]
    return max(times) if times and None not in times else None


def _stale(window: Any, processes: list[dict[str, Any]], fixed: list[Judged]) -> list:
    """Processes matching the pack's stale-code patterns that started before
    the fix was (last) installed, or whose program file was replaced under
    them; with no known install time, only the latter."""
    patterns = window.stale_code.programs if window.stale_code else []
    found = []
    for process in processes:
        names = {
            str(process.get("comm") or ""),
            str(process.get("exe") or "").removesuffix(" (deleted)").rsplit("/", 1)[-1],
        }
        if not any(fnmatch.fnmatchcase(n, p) for n in names for p in patterns):
            continue
        started = _time(process.get("start_time"))
        replaced = bool(process.get("exe_deleted"))
        fixed_at = _fix_time(names, fixed)
        if replaced or (started is not None and fixed_at is not None and started < fixed_at):
            found.append(process)
    return found


def _judge_one(
    key: str, name: str, version: str, installed: datetime | None, entries: list, manager: str
) -> Judged:
    """One installed package against every entry it matches: vulnerable if
    any says so (an entry with no fix first); can't judge if its version
    can't be read, if its epoch is one the fix doesn't write, if it sorts
    above a fix whose vendor's mark it doesn't carry, or if the entry calls
    the package native and this build has a revision (so the fix, with
    none, can't be the version's own numbering: 8.3.6 against
    8.3.6-0ubuntu0.24.04.5 would call every build of 8.3.6 fixed)."""
    when = installed.isoformat() if installed else None
    for entry in entries:
        if entry.fixed is None:
            return Judged(key, name, version, when, VULNERABLE, None, "no fix yet")
    decided, doubt = None, None
    for entry in entries:
        if entry.native and "-" in _unepoched(version):
            doubt = doubt or (
                f"the pack calls {name} native, with versions that have no revision, but"
                f" installed {version} has one: the fix {entry.fixed} can't judge it"
            )
            continue
        try:
            if manager == "pacman" and not PACMAN_VERSION.fullmatch(version):
                # Without its release it would compare equal to every release of that version.
                raise VersionError(f"not a pacman package's version: {version[:100]!r}")
            older = compare(manager, version, entry.fixed) < 0
        except VersionError as exc:
            return Judged(key, name, version[:100], when, CANT_JUDGE, entry.fixed, str(exc))
        if older:
            return Judged(key, name, version, when, VULNERABLE, entry.fixed)
        if _unepoched(version) != version and _unepoched(entry.fixed) == entry.fixed:
            doubt = doubt or (
                f"installed {version} has an epoch and the pack's fix {entry.fixed} doesn't:"
                " they can't be compared as written"
            )
        # A native package's builds have no revision, so the vendor's mark doesn't
        # tell its own builds from others: Ubuntu's carry ubuntuN, ~YY.MM, or
        # neither when taken from Debian as they are.
        mark = _vendor_mark(entry.fixed) if entry.versions is None and not entry.native else None
        if mark is not None and not mark.search(version):
            doubt = doubt or (
                f"{version} isn't the vendor's own build (the fix {entry.fixed} is): a version"
                " from another repository needs its own entry"
            )
        decided = entry.fixed
    if doubt:
        return Judged(key, name, version, when, CANT_JUDGE, decided, doubt)
    return Judged(key, name, version, when, FIXED, decided)


def prior_raise(exposures: list[Exposure], cap: float) -> float:
    """The prior's log-odds raise from every pack's exposure, at most
    log(cap): several threats don't stack beyond what one may say."""
    return min(sum(e.log_ratio() for e in exposures), math.log(cap))
