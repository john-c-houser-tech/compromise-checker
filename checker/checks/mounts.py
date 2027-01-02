"""Mounts over the system's own folders, and over the kernel's lists (DESIGN.md §8.6).

Someone with root can mount one folder or file over another. What was there is still on the disk,
but neither this tool nor the server's own programs see it until the mount goes away (MITRE's
T1564.013). The collector sends the mounts in the places it reads, from the kernel's own table."""

from __future__ import annotations

import re
from typing import Any

from checker.checks import COMPROMISE, Context, Finding, check
from checker.snapshot import Snapshot, under, under_any

# Where people do give a disk its own file system: these, and any folder in /opt, which holds
# what administrators put there. Anywhere else in the system's folders it hides something.
DISK_PLACES = frozenset(
    (
        "/usr", "/usr/local", "/opt", "/boot", "/boot/efi", "/boot/firmware", "/efi", "/var",
        "/var/lib",
        "/var/spool", "/var/spool/cron", "/var/lib/dpkg", "/var/lib/rpm", "/var/lib/pacman",
        "/var/log", "/var/log/audit",
    )
)  # fmt: skip
# A container's host puts its own files over these: Docker, Podman, LXC and systemd-nspawn.
CONTAINER_FILES = frozenset(("/etc/resolv.conf", "/etc/hostname", "/etc/hosts"))
# systemd mounts the start-up disk here when something looks in the folder.
AUTOMOUNTED = frozenset(("/boot", "/boot/efi", "/efi"))
# What the kernel's own file systems are mounted as, whole.
KERNEL_MOUNTS = {
    "/proc": "proc",
    "/sys": "sysfs",
    "/sys/kernel/security": "securityfs",
    "/sys/fs/selinux": "selinuxfs",
}
# An empty folder over one of these isn't someone hiding a kernel module in particular: Podman
# lays one over SELinux's state, and systemd-nspawn makes /sys of one, with parts of the real one.
MASKED_IN_CONTAINERS = frozenset(("/sys", "/sys/fs/selinux"))
# LXC's: a container's own numbers over these files, and no others.
LXCFS_FILES = frozenset(("/proc/stat", "/proc/uptime"))
# Folders the collector searches each on its own, so a disk mounted there is searched.
SEARCHED = frozenset(("/usr", "/usr/local", "/opt", "/boot", "/boot/efi", "/efi"))
NOTE = "mounted over "  # how the notes in the coverage start
UNSEARCHED = "not searched: "
MAX_NOTES = 20
# What tells one mount from another at the same place.
_IDENTITY = ("root", "fstype", "own", "loop", "auto", "mounts")


def _in_kernel(point: str) -> bool:
    return under(point, "/proc") or under(point, "/sys")


def kernel_list(item: dict[str, Any]) -> bool:
    """Whether a mount that isn't ordinary lies over one of the kernel's own lists."""
    point = item["point"]
    masked = point in MASKED_IN_CONTAINERS and item.get("fstype") == "tmpfs"
    return _in_kernel(point) and not masked


def changed(before: dict[str, Any], now: dict[str, Any]) -> bool:
    """Whether another mount is there. One that systemd or autofs connects when it's used, and
    may leave again, is the same whether it is connected or not."""
    if (
        before.get("auto")
        and now.get("auto")
        and "autofs" in (before.get("fstype"), now.get("fstype"))
    ):
        return False
    return any(before.get(k) != now.get(k) for k in _IDENTITY)


def ordinary(item: dict[str, Any]) -> bool:
    """Whether a mount hides nothing that matters: one that servers have as they are set up."""
    point, root, fstype = item["point"], str(item.get("root")), str(item.get("fstype"))
    if point == "/run":  # always in memory, made at each start
        return fstype == "tmpfs" and root == "/" and item.get("mounts") == 1
    if _in_kernel(point):
        if item.get("other"):
            return False  # one that shows less, or other things, than the server's own
        if KERNEL_MOUNTS.get(point) == fstype and root == "/":
            return True
        if fstype == "fuse.lxcfs":
            return point in LXCFS_FILES
        # A part of the same file system over itself, as containers have to make it read-only.
        top, _, inside = point[1:].partition("/")
        return fstype == KERNEL_MOUNTS[f"/{top}"] and root == f"/{inside}"
    if point in CONTAINER_FILES:
        return True
    if _idle(item):
        return point in AUTOMOUNTED
    return _disk_place(item)


def _idle(item: dict[str, Any]) -> bool:
    """Whether a drive that is connected when it's used wasn't."""
    return item.get("fstype") == "autofs"


def _disk_place(item: dict[str, Any]) -> bool:
    """Whether a disk's own file system is mounted where servers do have one."""
    point = item["point"]
    return bool(item.get("own")) and (point in DISK_PLACES or under(point, "/opt"))


def _has(snapshot: Snapshot | None) -> bool:
    return snapshot is not None and "mounts" in snapshot.sections


def _mounts(snapshot: Snapshot | None) -> dict[str, dict[str, Any]]:
    section = snapshot.sections.get("mounts") if snapshot else None
    items = section.items if section else {}
    return {key: item for key, item in items.items() if isinstance(item.get("point"), str)}


def notes(snapshot: Snapshot) -> list[str]:
    """What the coverage says of mounts: the report can't show what is under them, and some
    folders aren't searched for one. Said of every one, whatever the baseline had."""
    hidden, unsearched = [], []
    for item in _mounts(snapshot).values():
        point = item["point"]
        if not ordinary(item):
            if not kernel_list(item):  # that is always a finding
                hidden.append(f"{NOTE}{point}: the files that were there can't be seen")
        elif _idle(item):
            unsearched.append(f"{UNSEARCHED}{point}, as nothing was using the disk mounted there")
        elif under(point, "/opt") and point not in SEARCHED:
            unsearched.append(f"{UNSEARCHED}{point}, as it is a disk of its own")
    found = []
    for start, said in ((NOTE, hidden), (UNSEARCHED, unsearched)):
        if len(said) > MAX_NOTES:
            said[MAX_NOTES:] = [f"{start}{len(said) - MAX_NOTES} more places"]
        found += said
    return found


def doubtful(context: Context) -> set[str]:
    """Each mount point whose files can't be compared with the baseline's: those that are a high
    finding, new or changed since then. Where the same is mounted as then, both checks saw the
    same files, and at a first analysis nothing is compared. A new disk where servers do have one
    is a low finding, and one that is gone is none, so they would only make the report weaker
    (John, 2026-12-31)."""
    if not (_has(context.snapshot) and _has(context.baseline_snapshot)):
        return set()
    before = _mounts(context.baseline_snapshot)
    return {
        item["point"]
        for key, item in _mounts(context.snapshot).items()
        if not ordinary(item)
        and not _in_kernel(item["point"])
        and (key not in before or changed(before[key], item))
    }


_CHANGE_PATH = re.compile(r"/[^:]*")


def doubt_under_mounts(context: Context, findings: list[Finding]) -> None:
    """Marks as uncertain each finding about a file under such a mount, and no other: a mount
    made to weaken the report weakens only what it covers, and is a finding itself."""
    points = doubtful(context)
    if not points:
        return
    for finding in findings:
        if finding.uncertain or finding.check == "files.covered":
            continue
        paths = [e.removeprefix("path:") for e in finding.entities if e.startswith("path:")]
        for ref in finding.evidence:
            key = (ref.get("change") or ref.get("item") or [None])[-2 if "change" in ref else -1]
            if isinstance(key, str) and (match := _CHANGE_PATH.match(key)):
                paths.append(match[0])
        covers = [under_any(path, points) for path in paths]
        if covers and all(covers):
            finding.uncertain = f"what is mounted over {covers[0]} changed since the baseline"


def _laid(item: dict[str, Any]) -> str:
    """What is mounted there, in words."""
    root, fstype = str(item.get("root") or "?"), str(item.get("fstype") or "?")
    kind = "a file made to look like a disk, " if item.get("loop") else ""
    return f"{kind}{root} of a file system of type {fstype}"


def _new_disk(
    context: Context, key: str, item: dict[str, Any], before: dict[str, Any] | None
) -> list[Finding]:
    """A disk where servers do have one, but not there at the baseline, or another one. Mostly an
    administrator's, but root can mount one, or a Btrfs subvolume, to hide what was there."""
    if before is not None and not changed(before, item):
        return []
    point = item["point"]
    evidence = [context.change_ref("mounts", key, "added" if before is None else "changed")]
    new = context.new_since_previous("mounts", key)
    if item.get("auto") and not (before and before.get("auto")):
        # Said the same whether it is connected now or not, so that it doesn't come and go.
        return [
            Finding(
                "files.covered",
                "A disk was set to connect only when it's used",
                COMPROMISE,
                "low",
                f"the disk at {point} was set to connect only when it's used since the baseline,"
                " so the files that were there can't be seen",
                [f"path:{point}"],
                evidence,
                new=new,
                variant="automount",
            )
        ]
    subvolume = item.get("fstype") == "btrfs" and item.get("root") != "/"
    what = "Btrfs subvolume" if subvolume else "disk"
    said = (
        f"a {what} was mounted over {point} since the baseline" if before is None
        else f"what is mounted over {point} changed since the baseline, to another {what}"
    )  # fmt: skip
    return [
        Finding(
            "files.covered",
            "A disk was mounted over a system folder since the baseline",
            COMPROMISE,
            "low",
            f"{said}, so the files that were there can't be seen (mounted there: {_laid(item)})",
            [f"path:{point}"],
            evidence,
            new=new,
            variant="disk",
        )
    ]


@check(
    "files.covered",
    "Mounts over the system's folders, or over the kernel's own lists",
    variants=("automount", "disk", "kernel", "unlisted", "unread"),
)
def covered(context: Context) -> list[Finding]:
    findings = []
    before = _mounts(context.baseline_snapshot)
    for key, item in sorted(_mounts(context.snapshot).items()):
        point = item["point"]
        if ordinary(item):
            if _has(context.baseline_snapshot) and (_disk_place(item) or _idle(item)):
                findings += _new_disk(context, key, item, before.get(key))
            continue
        evidence: list[dict[str, Any]] = [{"item": ["mounts", key]}]
        if kernel_list(item):
            findings.append(
                Finding(
                    "files.covered",
                    "Something is mounted over one of the kernel's own lists",
                    COMPROMISE,
                    "critical",
                    f"something is mounted over {point}, so what the kernel says there can't be"
                    f" believed: a hidden kernel module, say (mounted there: {_laid(item)})",
                    [f"path:{point}"],
                    evidence,
                    new=context.new_since_previous("mounts", key),
                    variant="kernel",
                )
            )
            continue
        how = None
        if _has(context.baseline_snapshot):
            if key not in before:
                how = "added"
            elif changed(before[key], item):
                how = "changed"
            else:
                continue  # the baseline had it: only a note (notes())
            evidence = [context.change_ref("mounts", key, how)]
        since = (
            "new since the baseline" if how == "added"
            else "changed since the baseline" if how
            else "the baseline's check didn't look at mounts" if context.baseline_snapshot
            else "there is no baseline to compare with"
        )  # fmt: skip
        findings.append(
            Finding(
                "files.covered",
                "Something is mounted over a system folder",
                COMPROMISE,
                "high" if how else "medium",
                f"something is mounted over {point}, so the files that were there can't be seen:"
                f" {since} (mounted there: {_laid(item)})",
                [f"path:{point}"],
                evidence,
                new=context.new_since_previous("mounts", key),
            )
        )
    for point in sorted(set(context.snapshot.live.get("unlisted_mounts") or [])):
        findings.append(
            Finding(
                "files.covered",
                "A mount is missing from the kernel's list",
                COMPROMISE,
                "high",
                f"something is mounted over {point}, but the kernel's list of mounts doesn't show"
                " it",
                [f"path:{point}"],
                variant="unlisted",
            )
        )
    summary = context.snapshot.live.get("process_summary") or {}
    read, listed = summary.get("mounts_complete"), summary.get("system_mounts_complete")
    if listed is not None and not (read and listed):
        findings.append(
            Finding(
                "files.covered",
                "Not every mount could be looked at",
                COMPROMISE,
                "high",
                "a mount that hides files or processes may have been missed: "
                + (
                    "there are more mounts over the system's folders, or the processes', than this"
                    " tool looks at, and far more than servers ordinarily have"
                    if read or listed
                    else "the kernel's list of mounts couldn't be read to its end"
                ),
                variant="unread",
            )
        )
    return findings
