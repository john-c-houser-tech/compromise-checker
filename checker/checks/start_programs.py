"""The programs the firmware starts from the start-up disk, and grub's settings beside them,
where no package owns them (DESIGN.md §8.4).

Ubuntu's packages put copies of shim and grub on that disk, and Arch builds its own programs, so
no package can say that one was changed. They are compared with the baseline instead. The start-up
archive (initramfs) in /boot isn't: each server builds its own at every kernel update."""

from __future__ import annotations

import re
from typing import Any

from checker.checks import COMPROMISE, Context, Finding, check
from checker.snapshot import Snapshot

# What servers that build their own start-up programs build them with, or of. An update of one of
# these makes new ones.
BUILDERS = re.compile(
    r"^(?:linux|kernel|grub|shim|systemd|limine|mkinitcpio|dracut|booster|sbctl|ukify|refind|"
    r"efibootmgr|fwupd|plymouth|cryptsetup|lvm2|nvidia|[a-z]+-ucode|[a-z]+-microcode)"
    r"(?:$|[-:_.0-9 ])"
)
UNREAD = "a start-up program couldn't be read: "
NOT_COMPARED = "start-up programs not compared with the baseline's: "
UNSEEN = "start-up programs not seen this time: "
UNMOUNTED = "no start-up disk is mounted there now, as one was at the baseline: "


def _has(snapshot: Snapshot | None) -> bool:
    return snapshot is not None and "start_programs" in snapshot.sections


def _looked(snapshot: Snapshot, key: str = "looked") -> set[str]:
    return set((snapshot.live.get("start_programs") or {}).get(key) or [])


def _disk(path: str, folders: set[str]) -> str | None:
    """Which of these a file is on: /boot/efi's aren't /boot's."""
    return max((f for f in folders if path.startswith(f + "/")), key=len, default=None)


_RESCUE = re.compile(r"/boot/vmlinuz-0-rescue-[0-9a-f]{32}")


def _rescue(path: str) -> bool:
    """A rescue kernel: a copy made once, which outlives the package it was made from."""
    return bool(_RESCUE.fullmatch(path))


def _idle(snapshot: Snapshot, folder: str) -> bool:
    """Whether the disk is one that is connected only when it's used: files.covered's note says
    that it wasn't."""
    mounts = snapshot.sections.get("mounts")
    items = mounts.items.values() if mounts else ()
    return any(i.get("point") == folder and i.get("fstype") == "autofs" for i in items)


def _reported(context: Context, path: str) -> bool:
    item = context.items("package_changes").get(path) or {}
    return bool({"changed", "missing"} & set(item.get("results") or []))


def _built(context: Context) -> list[str]:
    """The packages of BUILDERS updated since the baseline."""
    diff = context.changes("packages") or {}
    keys = {k for kind in ("added", "changed") for k in diff.get(kind) or {}}
    return sorted(k for k in keys if BUILDERS.match(k))


@check(
    "persistence.start_programs",
    "Start-up programs on the start-up disk that no package owns",
    needs_baseline=True,
    variants=("program", "own", "updated", "settings"),
)
def start_programs(context: Context) -> list[Finding]:
    now, then = context.snapshot, context.baseline_snapshot
    if not _has(now) or then is None:
        return []
    items = context.items("start_programs")
    before = then.sections["start_programs"].items if _has(then) else {}
    looked = _looked(then) if _has(then) else set()
    places = _looked(now) | looked
    missed = {_disk(path, places) for path in items} - looked - {None}
    for folder in sorted(missed):
        context.gaps.append(f"{NOT_COMPARED}{folder}, where the baseline's check saw none")
    was_mounted = _looked(then, "mounted") if _has(then) else set()
    for folder in sorted((was_mounted - _looked(now, "mounted")) & _looked(now)):
        context.gaps.append(f"{UNMOUNTED}{folder}")
    for folder in sorted(looked - _looked(now)):
        if not _idle(now, folder) and any(_disk(path, places) == folder for path in before):
            context.gaps.append(f"{UNSEEN}{folder}, which the baseline's check could look at")
    hashes = {item.get("sha256") for item in before.values()} - {None}
    # Where every program was a package's, as on Ubuntu, no other has a reason to be there. Each
    # disk for itself, and a rescue kernel says nothing of the others.
    own = {
        _disk(path, places) for path, i in before.items()
        if i.get("packaged") is False and not i.get("settings") and not _rescue(path)
    }  # fmt: skip
    whole = (now.live.get("start_programs") or {}).get("compared")
    updates, updated, findings = _built(context), [], []
    for path, item in sorted(items.items()):
        old = before.get(path)
        disk = _disk(path, places)
        if disk in missed:
            continue
        if old and all(old.get(k) == item.get(k) for k in ("sha256", "size")):
            if item.get("sha256") is None:
                context.gaps.append(f"{UNREAD}{path}")
            continue
        if item.get("packaged") or item.get("sha256") in hashes:
            continue  # an installed package's, or a copy of one the baseline had
        if (
            old
            and item.get("settings")
            and old.get("starts")
            and old["starts"] == item.get("starts")
        ):
            continue  # the same file from the same disk, in other words (John, 2027-01-01)
        if _reported(context, path):
            continue  # package.changed compared it with what its package says
        # One that was a package's then isn't one this server builds.
        builds = disk in own and not (old or {}).get("packaged")
        how = "changed" if old else "added"
        ref = context.change_ref("start_programs", path, how)
        if builds and updates and not item.get("settings"):
            updated.append((path, ref))
            continue
        findings.append(_finding(context, path, item, how, ref, builds, bool(whole)))
    if updated:
        paths = [path for path, _ in updated]
        findings.append(
            Finding(
                "persistence.start_programs",
                "Start-up programs this server builds were made again",
                COMPROMISE,
                "low",
                f"{len(paths)} start-up program(s) that no package owns, with packages they are"
                f" built with updated since the baseline ({_few(updates)}): {_few(paths)}",
                [f"path:{path}" for path in paths],
                [ref for _, ref in updated],
                new=any(context.new_since_previous("start_programs", path) for path in paths),
                uncertain=context.uncertain("start_programs"),
                variant="updated",
            )
        )
    return findings


def _few(names: list[str]) -> str:
    return ", ".join(names[:6]) + (f" and {len(names) - 6} more" if len(names) > 6 else "")


def _finding(
    context: Context, path: str, item: dict[str, Any], how: str, ref: dict, own: bool, whole: bool
) -> Finding:
    said = "new since the baseline" if how == "added" else "changed since the baseline"
    if item.get("sha256") is None:
        said = "new since the baseline" if how == "added" else "was read at the baseline"
        said += ", and couldn't be read now"
    if item.get("settings"):
        variant, band, title = "settings", "medium", "grub's settings on the start-up disk changed"
        text = f"{path}: {said}. They say what the server starts"
    elif _rescue(path):
        variant, band, title = "own", "medium", "A start-up program changed"
        text = (
            f"{path}: {said}, and not the same as an installed kernel's. A rescue kernel stays"
            " when the kernel it was copied from is removed"
        )
    elif own:
        variant, band, title = "own", "medium", "A start-up program changed"
        text = (
            f"{path}: {said}, and not an installed package's. This server had such programs"
            " before, but nothing they are built with was updated"
        )
    else:
        variant, band, title = "program", "high", "A start-up program isn't any package's"
        text = (
            f"{path}: {said}, and not the same as any installed package's, as every start-up"
            " program was at the baseline"
        )
    if item.get("sha256") is None:
        text = f"{path}: {said}"  # nothing can be said of what is in it
    uncertain = context.uncertain("start_programs")
    if not whole and variant != "settings":
        uncertain = uncertain or "the server's package records couldn't be read whole"
    if item.get("sha256") is None:
        uncertain = uncertain or "the file couldn't be read, so what is in it isn't known"
    return Finding(
        "persistence.start_programs",
        title,
        COMPROMISE,
        band,
        text,
        [f"path:{path}"],
        [ref],
        new=context.new_since_previous("start_programs", path),
        uncertain=uncertain,
        variant=variant,
    )
