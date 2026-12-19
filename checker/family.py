"""Which family of distributions a checked machine belongs to, from its os-release
(plans/arch-omarchy-plan-2026-12-17.md, A.1).

A family is the package manager whose records the checks read: rpm, dpkg or pacman. A system the
checker is tested on is named by its `ID`; one that isn't, such as an Arch derivative other than
Omarchy, is placed by the first word of its `ID_LIKE` that names a tested system, and reported as
not tested.

os-release is the checked machine's own word, so a hostile machine can name any system. The family
only words the report's coverage; nothing chooses which package records to trust by it. A.2 and A.3
check it against the package databases the collector found, and a mismatch is reported.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal

Family = Literal["rpm", "dpkg", "pacman"]

# The systems the checker is tested on, by os-release ID.
TESTED: dict[str, tuple[Family, str]] = {
    "rhel": ("rpm", "Red Hat Enterprise Linux"),
    "rocky": ("rpm", "Rocky Linux"),
    "almalinux": ("rpm", "AlmaLinux"),
    "ubuntu": ("dpkg", "Ubuntu"),
    "arch": ("pacman", "Arch Linux"),
    "omarchy": ("pacman", "Omarchy"),
}
# What a family is called in a report.
FAMILY_NAMES: dict[Family, str] = {"rpm": "RHEL", "dpkg": "Ubuntu", "pacman": "Arch"}
# Words in ID_LIKE that place a system in a family: any tested system's ID. Debian and Fedora
# aren't tested, so a system like only them is in no family.
LIKE: dict[str, Family] = {system: found for system, (found, _) in TESTED.items()}
_WORD = re.compile(r"[a-z0-9._-]{1,64}")


@dataclass(frozen=True)
class System:
    id: str | None  # os-release's ID, as the machine says it
    family: Family | None
    tested: bool  # named in TESTED, not only placed by ID_LIKE

    @property
    def name(self) -> str:
        """How a report names the system: "Omarchy", or os-release's ID ("linuxmint")."""
        if self.id in TESTED:
            return TESTED[self.id][1]
        return self.id or "an unknown system"


def _words(value: Any) -> list[str]:
    if not isinstance(value, str):
        return []
    return [word for word in value.lower().split() if _WORD.fullmatch(word)]


def system(os_item: dict[str, Any] | None) -> System:
    """The system from a snapshot's host `os` item ({"id", "version_id", "id_like"}) or
    os-release's own keys ({"ID", "ID_LIKE"})."""
    item = os_item if isinstance(os_item, dict) else {}
    ids = _words(item.get("id", item.get("ID")))
    found = ids[0] if ids else None
    if found in TESTED:
        return System(found, TESTED[found][0], True)
    for word in _words(item.get("id_like", item.get("ID_LIKE"))):
        if word in LIKE:
            return System(found, LIKE[word], False)
    return System(found, None, False)


# How each gap starts, so other parts can tell them apart (fleet, the web page's words).
NOT_TESTED = "system not tested"
MISMATCH = "system and packages disagree"
FOREIGN = "checked on the machine only"
MAX_GAP = 200  # what the command line and the fleet page show of a gap
_UNSHOWN = re.compile(r"[^A-Za-z0-9@._+:~-]")  # a pacman name or version holds none of these


def plain(text: str) -> str:
    """A name or version from the server as a coverage line shows it: what pacman never puts in
    one (a space, say) as "?", so it can't read as words of the checker's own."""
    return _UNSHOWN.sub("?", text)[:128]


def local_build(validation: Any) -> bool:
    """Whether pacman's VALIDATION for a package says it was built on the machine (from the AUR,
    say) or installed from a file: "none", with no signature and no checksum from a repository's
    database. "sha256" alone is a repository's package installed without a signature check
    (Omarchy's offline installer puts in hundreds so): a repository's, checked against the signed
    one off the server like any other."""
    words = set(validation.split()) if isinstance(validation, str) else set()
    return bool(words) and words <= {"none"}


def foreign_packages(snapshot: Any) -> dict[str, str | None]:
    """{package key ("yay x86_64"): version} of pacman's packages built on the machine (from the
    AUR, say) or installed from a file (decision 3; local_build). Their files are checked against
    pacman's own records only, which nothing signed backs. A package whose validation wasn't
    recorded isn't counted: that it is foreign isn't known."""
    builds = (getattr(snapshot, "live", None) or {}).get("package_builds")
    section = (getattr(snapshot, "sections", None) or {}).get("packages")
    items = section.items if section is not None else {}
    found: dict[str, str | None] = {}
    for key, build in (builds if isinstance(builds, dict) else {}).items():
        validation = build.get("validation") if isinstance(build, dict) else None
        if isinstance(key, str) and local_build(validation):
            version = (
                (items.get(key) or {}).get("version") if isinstance(items.get(key), dict) else None
            )
            found[key] = version if isinstance(version, str) else None
    return dict(sorted(found.items()))


def foreign_gap(foreign: dict[str, str | None]) -> list[str]:
    """The coverage line for them: how many, and as many by name and version as fit."""
    if not foreign:
        return []
    named = [
        f"{plain(key.rsplit(' ', 1)[0])} {plain(version) if version else '(no version)'}"
        for key, version in foreign.items()
    ]
    start = (
        f"{FOREIGN}: {len(named)} package{'s' if len(named) != 1 else ''} built on the machine or"
        " installed from a file, which nothing signed backs ("
    )
    shown: list[str] = []
    for i, name in enumerate(named):
        left = len(named) - i - 1
        end = f" and {left} more)" if left else ")"
        if len(start + ", ".join([*shown, name]) + end) > MAX_GAP:
            break
        shown.append(name)
    left = len(named) - len(shown)
    if not shown:  # the first name alone is too long to show
        return [f"{start}{left} not named here)"]
    return [start + ", ".join(shown) + (f" and {left} more)" if left else ")")]


def coverage_gaps(found: System, managers: Iterable[str] = ()) -> list[str]:
    """What a report's coverage says about the system: nothing when the machine didn't say what it
    is (the host's facts not collected has its own gap). `managers`: the package managers whose
    records the machine sent; os-release is the machine's own word, so a family they don't
    include is said."""
    if found.id is None and found.family is None:
        return []
    gaps = []
    present = sorted({m for m in managers if m in FAMILY_NAMES})
    if found.family is not None and present and found.family not in present:
        gaps.append(
            f"{MISMATCH}: {found.name} says it is in the {FAMILY_NAMES[found.family]} family, but"
            f" its package records are {' and '.join(present)}'s"
        )
    if found.family is None:
        # The collector's rpm and dpkg checks run on any machine that has their databases;
        # only the check against the distribution's signed packages is limited by name.
        gaps.append(f"{NOT_TESTED}: {found.name}, so packages aren't checked against signed ones")
    elif not found.tested:
        # Only the tested systems' packages are checked against signed ones: a derivative's own
        # repositories (Manjaro's, EndeavourOS's) and keys aren't Arch's.
        gaps.append(
            f"{NOT_TESTED}: {found.name}, in the {FAMILY_NAMES[found.family]} family: its checks"
            " may misjudge it; packages aren't checked against signed ones"
        )
    return gaps
