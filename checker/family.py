"""Which family of distributions a checked machine belongs to, from its os-release
(plans/arch-omarchy-plan-2026-12-17.md, A.1).

A family is the package manager whose records the checks read: rpm, dpkg or pacman. A system the
checker is tested on is named by its `ID`; one that isn't, such as an Arch derivative other than
Omarchy, is placed by the first word of its `ID_LIKE` that names a tested system, and reported as
not tested.
"""

from __future__ import annotations

import re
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
# Words in ID_LIKE that place a system in a family. Debian and Fedora aren't tested, so a system
# like only them is in no family.
LIKE: dict[str, Family] = {"rhel": "rpm", "ubuntu": "dpkg", "arch": "pacman"}
_WORD = re.compile(r"[a-z0-9._-]{1,64}")


@dataclass(frozen=True)
class System:
    id: str | None  # os-release's ID, as the machine says it
    family: Family | None
    tested: bool  # named in TESTED, not only placed by ID_LIKE

    @property
    def name(self) -> str:
        """How a report names the system: "Omarchy", "Linux Mint", "an unknown system"."""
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


def coverage_gap(found: System) -> str | None:
    """What a report's coverage says about the system, if anything."""
    if found.family is None:
        return (
            f"{found.name} isn't a system the checker knows: its packages and the files they"
            " install aren't checked"
        )
    gaps = []
    if not found.tested:
        gaps.append(
            f"{found.name} is in the {FAMILY_NAMES[found.family]} family but isn't tested:"
            " checks made for that family may miss or misjudge what is different on it"
        )
    if found.family == "pacman":
        # Until the collector reads pacman's database (A.2) and the checks use it (A.3).
        gaps.append(
            "Arch family: packages and the files they install aren't checked yet, and nor are"
            " pacman's hooks"
        )
    return "; ".join(gaps) or None
