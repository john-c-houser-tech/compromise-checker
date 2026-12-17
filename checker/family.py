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
ARCH_IN_PROGRESS = "Arch family checks in progress"
MISMATCH = "system and packages disagree"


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
        unsigned = (
            "" if found.family == "pacman" else "; packages aren't checked against signed ones"
        )
        gaps.append(
            f"{NOT_TESTED}: {found.name}, in the {FAMILY_NAMES[found.family]} family: its checks"
            f" may misjudge it{unsigned}"
        )
    if found.family == "pacman":
        # Until packages are checked against Arch's and Omarchy's signed ones (A.4): pacman's own
        # records, on the machine, are what its files are checked against.
        gaps.append(f"{ARCH_IN_PROGRESS}: pacman's packages aren't checked against signed ones yet")
    return gaps
