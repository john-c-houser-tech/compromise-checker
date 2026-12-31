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
from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from checker.packs.format import PACMAN_VERSION, Pack
from checker.packs.versions import VersionError, compare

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
    early: bool = False  # fixed before the package history says anything of it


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
    # start: it was fixed or gone before) or "applications" (a version folder's files, plan A.2)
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
# A release upgrade replaces packages shortly before and after base-files.
_UPGRADE_DAY = timedelta(days=1)
# More than this isn't how a server is run, and a log made to be slow to read isn't worth reading:
# past them, the answer is the cautious one.
_MOST_RELEASES, _MOST_RETURNS = 10, 20


def _shifted(when: datetime | None, by: timedelta) -> datetime | None:
    """A time moved, or None (no limit) past what a date can hold: a log can say year 9999."""
    try:
        return when + by if when is not None else None
    except OverflowError:
        return None


def _in_words(release: str) -> str:
    """ubuntu:24.04 as a person says it."""
    return release.replace("ubuntu:", "Ubuntu ")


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
    each version in its history by the release it was installed on. Without a known change of
    release (always, but on Ubuntu) there is only the one list."""

    def __init__(
        self,
        now: Entries,
        manager: str,
        other_builds: str,
        history: list[dict[str, Any]] | None = None,
        by_release: dict[str, Entries] | None = None,
        current: str = "",
    ):
        self.now, self.manager, self.other_builds = now, manager, other_builds
        self.current = current
        self.by_release = by_release or {}
        self.periods = _releases(history or [], current) if self.by_release else []
        # Whether the releases known are all it had. A history that starts with another release and
        # shows no change to this one has a part missing.
        self.made = _from_the_making(history or []) and (
            bool(self.periods)
            or all(
                _base_files_release(fields.get("version")) == current
                for fields in ((event.get("fields") or {}) for event in history or [])
                if fields.get("name") == "base-files"
            )
        )
        self.returns = 0  # of removed packages, over all of them (_MOST_RETURNS)
        self.known: dict[tuple[str | None, str, str], tuple[str, bool]] = {}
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
        """The standing of the version installed now."""
        return _state(name, version, self.now, self.manager, self.other_builds)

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
        if version is None or not self.periods:
            return self.installed(name, version)
        came = self._came(name, arch, version, seen)
        # One that names another release is that release's build, installed early or late.
        named = {f"ubuntu:{r}" for r in _NAMED_RELEASE.findall(version)} & self.by_release.keys()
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
        possible += sorted(named - set(possible))
        answers = [self._answer(r, name, version) for r in possible]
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
            for r in sorted(self.by_release, reverse=True)
            if r < self.current and (not self.made or r in had)
            and self._answer(r, name, version)[1]
        ]  # fmt: skip
        vulnerable = [r for r in older if self._answer(r, name, version)[0] == VULNERABLE]
        if not vulnerable:
            return None
        named = {f"ubuntu:{r}" for r in _NAMED_RELEASE.findall(version)}
        if named & set(older):
            return next((r for r in vulnerable if r in named), None)
        if self.current in named:
            return None
        if self.periods:
            came, began = self._came(name, arch, version, now), self.periods[-1][0]
            if came is not None and began is not None and came >= began:
                return None
            if self.then(name, arch, version, now) == FIXED:
                return None
        return vulnerable[0]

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
) -> Exposure:
    """The exposure of one host to one pack: its packages (_judge_packages)
    and, for a pack with applications, their installs in the web roots
    (`web`, a checker.packs.applications.WebEvidence; plan A.2). The host
    is exposed through either: the worse status, and the longer exposure."""
    if not pack.exposure.applications:
        return _judge_packages(
            pack, host, packages, processes, now, complete, history, earlier, history_complete,
            origins,
        )  # fmt: skip
    from checker.packs.applications import WebEvidence

    found = _judge_packages(
        pack, host, packages, processes, now, complete, history, earlier, history_complete,
        origins,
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
    builds a pacman machine's packages are."""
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
    history = sorted((h for h in history or [] if _time(h.get("time"))), key=lambda h: h["time"])
    other_builds = window.other_builds
    # Ubuntu alone for now (John, 2026-12-29): how an upgrade from RHEL 9 to 10 shows in dnf's
    # history hasn't been seen.
    by_release: dict[str, list] = {}
    for entry in window.packages if release.startswith("ubuntu:") else ():
        by_release.setdefault(entry.release, []).append(entry)
    lists = Lists(
        entries, manager, other_builds, history,
        {r: Entries(e, Origins()) for r, e in by_release.items()}, release,
    )  # fmt: skip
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
                    f"left from {_in_words(release_then)}, where the pack calls it vulnerable;"
                    f" the pack says nothing of it on {_in_words(release)}",
                )  # fmt: skip
        if judged is not None:
            found.packages.append(judged)
    statuses = {p.status for p in found.packages}
    # A package that was vulnerable in the window exposed the host until it was removed or fixed,
    # whatever is installed now.
    ended = _ended(
        history, lists, start,
        [k for k, item in packages.items() if item.get("manager") == manager], history_complete,
    )  # fmt: skip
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
    fixed = [p for p in found.packages if p.status == FIXED]
    for package in fixed:
        _arrival(package, history, earlier or [], lists, history_complete)
    # Every fixed package's time is needed: one unknown is a fix at an
    # unknown time. A package first installed already fixed, with nothing
    # vulnerable before it, extends no exposure.
    counted = [p for p in fixed if not p.fresh]
    times = [_time(p.fixed_since) for p in counted]
    fixed_at = max(times) if times and None not in times else (None if times else start)
    exact = bool(counted) and all(p.exact for p in counted)
    found.fixed_at = fixed_at.isoformat() if fixed_at and fixed_at != start else None
    found.fix_time_exact = exact
    if any(p.early and _time(p.fixed_since) == fixed_at for p in counted):
        found.fix_source = "history"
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
    found.fix_source = "history" if ended.early else "packages"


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
        and (arch is None or (h.get("fields") or {}).get("arch") in (None, arch, "all"))
    ]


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
    """When a fixed package's fix arrived. The package history dates it
    exactly: the change into a fixed version after which it stayed fixed
    (a change whose `previous` was still vulnerable starts it again: a
    retried upgrade). Removing it while fixed doesn't start it again, unless
    the history isn't whole, or something the pack covers was there
    vulnerable, under any name, when it came back. Exact only if the last
    change found is to the version installed now (else changes are missing)
    and its time is certain. A first install of a fixed version extends no
    exposure only if the history is whole and shows nothing vulnerable before
    it, under any name. Without the history, the last install or update is the latest it
    can have been, earlier if an earlier collection had this very version."""
    parts = package.key.split(" ")
    arch = parts[1] if len(parts) > 1 else None
    since, left = None, None
    already = returned = False  # fixed at the first change; back after a removal
    events = _events(history, package.name, arch)
    for event in events:
        fields = event.get("fields") or {}
        version, when = fields.get("version"), _time(event.get("time"))
        # The version installed now is judged as it was above, whenever it came.
        now = (
            lists.installed(package.name, version)
            if version == package.version
            else lists.then(package.name, arch, version, when)
        )
        before = lists.then(package.name, arch, fields.get("previous"), when)
        if event is events[0] and event.get("type") != "package.install":
            already = before == FIXED
        if version is None and before == FIXED:
            left = left or when
            if event is events[0] and event.get("type") == "package.remove":
                since = event  # it was fixed already: kept if it comes back, on the same terms
        elif now != FIXED:
            since, left = None, None
        else:
            lists.returns += left is not None
            returned = returned or left is not None
            if (
                since is None
                or before in (VULNERABLE, CANT_JUDGE)
                or (left and lists.returns > _MOST_RETURNS)
                or (left and not complete)
                or (left and _vulnerable_before(history, earlier, lists, event["time"]))
            ):
                since = event
            left = None
    if since is not None and (events[-1].get("fields") or {}).get("version") == package.version:
        package.fixed_since = since["time"]
        package.exact = not _uncertain(since)
        if already and returned and since is events[0]:
            # Fixed already at the first change the history (a whole one, or coming back would have
            # started it again) has of it, so before the history.
            package.fixed_since, package.exact, package.early = history[0]["time"], False, True
            package.fresh = _from_the_making(history)
            return
        package.fresh = (
            complete
            and since.get("type") == "package.install"
            and not (since.get("fields") or {}).get("previous")
            and not _vulnerable_before(history, earlier, lists, since["time"])
        )
        return
    latest = _time(package.installed)
    for collected, listing, _ in earlier:
        before = (listing.get(package.key) or {}).get("version")
        # Only this very version: one changed since could have been
        # downgraded and fixed again in between.
        if before == package.version and lists.installed(package.name, before) == FIXED:
            if latest is None or collected < latest:
                latest = collected
    package.fixed_since = latest.isoformat() if latest else None


def _vulnerable_before(history: list, earlier: list, lists: Lists, when: str) -> bool:
    """Whether anything the pack covers was still vulnerable (or couldn't be
    judged) just before `when`: the last change before it, under any name
    (dnf's obsoletes replace one name with another), left such a version
    installed; or an earlier collection listed one that didn't change since.
    (When one stopped being vulnerable before then is _ended's to say, or
    _arrival's.) Each architecture's package is its own."""
    moment = _time(when)
    if moment is None:
        return True
    last: dict[str, dict[str | None, tuple[Any, datetime]]] = {}
    for event in history:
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
            if version and lists.then(name, arch, str(version), at) in (VULNERABLE, CANT_JUDGE):
                return True
    for collected, listing, release in earlier:
        if collected >= moment:
            continue
        for key, item in listing.items():
            name, arch = (key.split(" ") + [""])[:2]
            changes = last.get(name, {})
            both = (arch, None, _ALL) if arch not in ("all", "noarch") else tuple(changes)
            if any(a in changes and changes[a][1] > collected for a in both):
                continue  # judged above, by what the change left
            if lists.on(release, name, str(item.get("version"))) in (VULNERABLE, CANT_JUDGE):
                return True
    return False


@dataclass(frozen=True)
class Ended:
    """When a package stopped being vulnerable."""

    when: datetime
    exact: bool = True
    removed: bool = True  # it was taken away; else fixed
    early: bool = False  # before the package history says anything of it: at the latest


def _ended(
    history: list, lists: Lists, start: datetime, installed: Iterable[str], complete: bool
) -> Ended | None:
    """The last time, in the window, that a package stopped being vulnerable, by the package
    history: it was removed, or fixed (whether or not it was removed later). For those installed
    now (`installed`, the listing's keys), _arrival says the same or later.

    A purge after the removal takes only the settings left behind, though dpkg names the version
    again; an install names the version whose settings it finds. When that is the first the
    history says of a package, and the version was vulnerable, it was gone at the latest when the
    history starts, or, if part of that is missing, by then. So it is, after a release upgrade,
    with one that isn't installed now and was already fixed at its first change. Neither counts
    when the history starts with the server's making: it was never on this server before."""
    ends: list[Ended] = []
    gone: set[tuple[Any, Any]] = set()
    met: set[tuple[Any, Any]] = set()
    here = {tuple((key.split(" ") + [""])[:2]) for key in installed}
    names = {name for name, _ in here}
    made = complete and _from_the_making(history)
    for event in history:
        fields = event.get("fields") or {}
        name, arch, before = str(fields.get("name")), fields.get("arch"), fields.get("previous")
        key, when, kind = (name, arch), _time(event.get("time")), event.get("type")
        away, first = key in gone, key not in met
        met.add(key)
        if fields.get("version") is not None:
            gone.discard(key)
        elif kind in ("package.remove", "package.purge"):
            gone.add(key)
        else:
            continue
        if not before or when is None:
            continue
        by = (_time(history[0].get("time")) if complete else None) or when
        there = lists.then(name, arch, str(before), when)
        if kind == "package.install" or (kind == "package.purge" and (away or first)):
            if first and not made and there in (VULNERABLE, CANT_JUDGE):
                ends.append(Ended(by, exact=False, removed=False, early=True))
        elif there in (VULNERABLE, CANT_JUDGE):
            # Fixed, or changed for another vulnerable one, whose end is a later change.
            removed = fields.get("version") is None
            exact = removed or (complete and not _uncertain(event))
            ends.append(Ended(when, exact, removed))
        elif there == "absent" and kind == "package.remove":
            # As it was judged while installed: left from an earlier release, vulnerable there.
            if lists.left_over(name, arch, str(before), when):
                ends.append(Ended(when))
        elif (
            there == FIXED
            and first
            and lists.periods
            and not made
            and not _is_here(name, arch, here, names)
        ):
            ends.append(Ended(by, exact=False, removed=False, early=True))
    return max((e for e in ends if e.when > start), key=lambda e: e.when, default=None)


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

    times = [_time(p.fixed_since) for p in [p for p in fixed if may_carry(p)] or fixed]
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
