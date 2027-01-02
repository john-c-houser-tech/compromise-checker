"""System binary integrity (DESIGN.md §8.5): ★ package files changed,
set-user-ID and capability files, executables no package installed."""

from __future__ import annotations

import re

from checker import declared as declared_states
from checker.checks import COMPROMISE, HYGIENE, Context, Finding, check
from checker.snapshot import Snapshot

# What an intruder replaces to hide or to keep access.
CRITICAL = {
    "ps",
    "ls",
    "ss",
    "netstat",
    "top",
    "find",
    "lsof",
    "w",
    "who",
    "last",
    "lastlog",
    "pstree",
    "sshd",
    "sshd-session",
    "sshd-auth",
    "ssh",
    "login",
    "sudo",
    "su",
    "passwd",
    "chsh",
    "crontab",
    "bash",
    "sh",
    "dash",
    "systemd",
    "init",
    "journalctl",
    "rsyslogd",
    "auditd",
    "ip",
    "ifconfig",
    "kill",
    "pgrep",
    "pkill",
    "md5sum",
    "sha256sum",
    "rpm",
    "dpkg",
}
CRITICAL_LIBRARY = re.compile(
    r"/(?:ld-linux[^/]*|libc\.so[^/]*|libpam[^/]*|libaudit[^/]*|libsystemd[^/]*|pam_[^/]+\.so)$"
)
PROGRAM_DIRS = re.compile(r"/(?:s?bin|libexec|lib(?:32|64|x32)?)/")
# Device nodes systemd makes to mask paths (InaccessiblePaths=).
SYSTEMD_OWN = ("/run/systemd/inaccessible/",)
# Capabilities that amount to root, or to reading or changing anything.
ROOT_CAPABILITIES = (
    "cap_setuid",
    "cap_setgid",
    "cap_sys_admin",
    "cap_sys_ptrace",
    "cap_sys_module",
    "cap_dac_override",
    "cap_dac_read_search",
    "cap_chown",
    "cap_fowner",
    "cap_bpf",
    "cap_sys_rawio",
)


def _critical(path: str) -> bool:
    return (bool(PROGRAM_DIRS.search(path)) and path.rsplit("/", 1)[-1] in CRITICAL) or bool(
        CRITICAL_LIBRARY.search(path)
    )


# Files packages generate after installing (so no package lists them).
GENERATED = re.compile(r"/(?:dist|site)-packages/.*\.(?:cache|pyc)$|/__pycache__/")


def _generated(path: str) -> bool:
    return bool(GENERATED.search(path))


def _owners_known(context: Context) -> bool:
    summary = context.snapshot.live.get("system_files_summary") or {}
    return bool(summary.get("owners")) and summary.get("owners_complete") is not False


def _mode(text) -> int | None:
    try:
        return int(str(text), 8)
    except ValueError:
        return None


def _mode_kind(title: str) -> str:
    """A mode change's variant: privilege gained, permissions opened, or neither."""
    if "set-user-ID" in title:
        return "privilege"
    if title.startswith("A package file's mode changed"):
        return "mode"
    return "permissions"  # its type, a sticky bit, writable or readable by others


# What the firmware and the boot loader start: boot loaders and kernels. An update changes the
# package's record of them too. John, 2027-01-01.
START_UP = re.compile(
    r"^/(?:boot|efi)/(?:.+\.efi|(?:.+/)?vmlinu[xz][^/]*)$"
    # What those are copied from: the next update puts them there.
    r"|^/(?:usr/)?lib/modules/[^/]+/vmlinuz$|^/usr/(?:lib|share)/.+\.efi(?:\.[a-z.]+)?$",
    re.IGNORECASE,
)
START_DISKS = ("/boot/efi", "/efi", "/boot")


def _disk_gone(context: Context, path: str) -> str | None:
    """The start-up disk a file is on, if it isn't mounted now though the baseline had it so: its
    files are all missing then, which is the coverage's to say."""
    disk = next((d for d in START_DISKS if path.startswith(d + "/")), None)
    before = context.baseline_snapshot
    if disk is None or before is None:
        return None

    def mounted(snapshot: Snapshot) -> bool:
        section = snapshot.sections.get("mounts")
        points = {i.get("point") for i in section.items.values()} if section else set()
        start = (snapshot.live.get("start_programs") or {}).get("mounted") or []
        return disk in points or disk in start

    return disk if mounted(before) and not mounted(context.snapshot) else None


NOT_MOUNTED = "start-up files not compared, as their disk isn't mounted: "


def _is_program(path: str) -> bool:
    return (
        _critical(path)
        or bool(PROGRAM_DIRS.search(path) or START_UP.match(path))
        or ".so" in path.rsplit("/", 1)[-1]
    )


def _difference(
    path: str, item: dict, root_group: bool = False
) -> tuple[str, str, str, str] | None:
    """(title, band, detail, variant) for how a package file differs, the worst of
    its results; None when it only couldn't be checked."""
    results = set(item.get("results") or [item.get("result")])
    critical, program = _critical(path), _is_program(path)
    worst = None

    def consider(title, band, detail, variant):
        nonlocal worst
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        if worst is None or order[band] < order[worst[1]]:
            worst = (title, band, detail, variant)

    if results & {"changed", "missing"}:
        what = "changed" if "changed" in results else "missing"
        if critical:
            consider(
                "A critical system program or library differs from its package",
                "critical",
                what,
                "program",
            )
        elif START_UP.match(path):
            consider("A start-up program differs from its package", "high", what, "program")
        elif program:
            consider(
                "A system program or library differs from its package", "medium", what, "program"
            )
        else:
            consider("A package file differs from its package", "low", what, "file")
    if "mode" in results:
        program_like = critical or bool(START_UP.match(path))
        title, band, detail = _mode_change(path, item, program_like, root_group, critical)
        consider(title, band, detail, _mode_kind(title))
    if "capabilities" in results:
        consider(
            "A package file's capabilities changed",
            "high",
            f"capabilities {item.get('expected_capabilities')} → {item.get('capabilities')}",
            "privilege",
        )
    if "link" in results:
        consider(
            "A package's link points elsewhere",
            "high" if program else "medium",
            "its link target differs from the package's",
            "program" if program else "file",
        )
    if results & {"owner", "group"}:
        consider(
            "A package file's owner or group changed",
            "high" if critical else "medium",
            f"owner {item.get('expected_owner') or item.get('expected_group')} →"
            f" {item.get('owner') or item.get('group')}",
            "permissions",
        )
    return worst


# Files whose contents are secret: reading them is the harm.
SECRET_FILES = re.compile(r"^/etc/(?:g?shadow-?|sudoers(?:\.d/.*)?|ssh/ssh_host_.*_key)$")
# Directories kept private (opening them exposes what is inside).
PRIVATE_DIRS = re.compile(r"^/(?:root|home/[^/]+|etc/ssl/private|etc/sudoers\.d|var/lib/[^/]+)$")


def _root_alone(context: Context) -> bool:
    """Whether root is the only account in the group root (GID 0), of those kept on the server,
    and nothing runs in that group as anyone else, as a service or container can be set to."""
    for name in ("accounts", "groups"):
        section = context.snapshot.sections.get(name)
        if section is None or not section.complete or not section.items:
            return False
    accounts, groups = context.items("accounts"), context.items("groups")
    if any(type(item.get("gid")) is not int for item in (*accounts.values(), *groups.values())):
        return False
    inside = {name for name, item in accounts.items() if item["gid"] == 0}
    for item in groups.values():
        if item["gid"] == 0:
            inside |= set(item.get("members") or [])
    listed = context.snapshot.live.get("process_summary") or {}
    if listed.get("listing_complete") is not True:
        return False  # one left out could be in the group
    running = context.snapshot.live.get("processes") or []
    # Real, effective, saved and file-system IDs: sudo starts as someone else but acts as root,
    # and atd keeps root's group only as its real one, which gives it no access.
    ids = [(p.get("uids") or [], p.get("gids") or []) for p in running]
    if not ids or any(len(uids) != 4 or len(gids) != 4 for uids, gids in ids):
        return False
    return inside == {"root"} and not any(uids[1] and 0 in gids[1:] for uids, gids in ids)


def _mode_change(
    path: str, item: dict, critical: bool, root_group: bool = False, private: bool = False
) -> tuple[str, str, str]:
    """How a package file's mode changed, rated by what it allows now. `root_group`: root is the
    only account in its group, so a file only that group may write is still only root's.
    `private`: that others can read it is serious too; a boot loader has nothing to hide."""
    now, expected = _mode(item.get("mode")), _mode(item.get("expected_mode"))
    detail = f"mode {item.get('expected_mode')} → {item.get('mode')}"
    if now is None or expected is None:
        return "A package file's mode changed (it couldn't be read)", "medium", detail
    gained = now & ~expected
    directory = (expected & 0o170000) == 0o040000
    if (now ^ expected) & 0o170000:
        return "A package file's type changed", "high" if critical else "medium", detail
    if gained & 0o6000:
        return "A package file gained set-user-ID or set-group-ID", "high", detail
    if directory and expected & 0o1000 and not now & 0o1000:
        return "A shared directory lost its sticky bit", "high", detail
    if gained & 0o022:
        # Nothing gained by others, reading included. And with an access list, the group's bits
        # may be what a named account was given.
        for_group = not gained & 0o007 and item.get("access_list") is False
        if root_group and for_group and item.get("gid") == 0 and not critical:
            return (
                "A package file became writable by its group or everyone",
                "low",
                f"{detail}, for the group root, which lists no other account",
            )
        return (
            "A package file became writable by its group or everyone",
            "high" if critical else "medium",
            detail,
        )
    if gained & 0o044 and not directory:
        secret = bool(SECRET_FILES.search(path))
        return (
            "A package file became readable by its group or everyone",
            "high" if secret or private else "medium",
            detail,
        )
    if gained & 0o055 and directory and PRIVATE_DIRS.search(path):
        return "A private directory was opened to others", "medium", detail
    # Execute or read bits on an ordinary directory (an image shipping
    # /boot/efi 755 where the package says 700), or permissions tightened.
    return "A package file's mode changed", "low", detail


@check(
    "package.changed",
    "System files that differ from their package",
    variants=("program", "file", "privilege", "permissions", "mode", "lists", "config"),
)
def package_changed(context: Context) -> list[Finding]:
    findings = []
    uncertain = context.uncertain("package_changes")
    # What a repository's package itself declares (Arch: tmpfiles.d, Postfix's table): not a change.
    declared = declared_states.declarations(context.snapshot)
    signed = declared_states.repository_packages(context.snapshot)
    unmounted: set[str] = set()
    unchecked: list[str] = []
    root_group = _root_alone(context)
    for path, item in context.items("package_changes").items():
        package = item.get("package") or "?"
        results = set(item.get("results") or [item.get("result")])
        if item.get("configuration"):
            if results - {"unreadable", "refused"}:
                findings.append(
                    Finding(
                        "package.changed",
                        "A package's configuration file was edited",
                        HYGIENE,
                        "info",
                        f"{path} ({package}): {', '.join(sorted(results, key=str))}",
                        [f"path:{path}", f"package:{package}"],
                        [{"item": ["package_changes", path]}],
                        variant="config",
                    )
                )
            continue
        if declared_states.explained(path, item, declared, context.snapshot, signed):
            continue
        if declared_states.opened_by_its_service(path, item, context.snapshot):
            continue
        if results == {"missing"} and (disk := _disk_gone(context, path)):
            unmounted.add(disk)
            continue
        found = _difference(path, item, root_group)
        if found is None:  # unreadable or refused: coverage, not a finding
            if _is_program(path):
                unchecked.append(path)
            continue
        title, band, detail, variant = found
        findings.append(
            Finding(
                "package.changed",
                title,
                COMPROMISE,
                band,
                f"{path} ({package}): {detail}"
                + (f", {item['reason']}" if item.get("reason") else ""),
                [f"path:{path}", f"package:{package}"],
                [{"item": ["package_changes", path]}],
                uncertain=uncertain,
                variant=variant,
            )
        )
    for disk in sorted(unmounted):
        context.gaps.append(f"{NOT_MOUNTED}{disk}")
    # A collector from before 0.3.14, which sends no mounts, left out GnuPG's programs and some with
    # two names on purpose: saying so after an update would read as the server hiding something.
    if unchecked and "mounts" in context.snapshot.sections:
        context.gaps.append(
            f"{len(unchecked)} program(s) couldn't be compared with their package:"
            f" {', '.join(sorted(unchecked)[:3])}"
        )
    diff = context.changes("checksum_store")
    if diff is not None and (diff["added"] or diff["changed"] or diff["removed"]):
        touched = [(how, k) for how in ("added", "changed", "removed") for k in diff[how]]
        updated = _packages_changed(context)
        installed = {_name_arch(k) for k in context.items("packages")}
        folders = _pacman_folders(context)
        unexplained = [
            (how, k) for how, k in touched if not _list_explained(k, updated, installed, folders)
        ]
        if unexplained:
            names = ", ".join(k.rsplit("/", 1)[-1] for _, k in unexplained[:3])
            more = f" and {len(unexplained) - 3} more" if len(unexplained) > 3 else ""
            band = "low"
            summary = (
                f"{len(touched)} list file(s), {len(unexplained)} not put down to a package"
                f" installed, updated or removed since the baseline ({names}{more}): expected"
                " after package installs and updates; a rewrite to hide a replaced file would"
                " show here too"
            )
        else:
            band = "info"
            summary = (
                f"{len(touched)} list file(s), each for a package installed, updated or removed"
                " since the baseline, or dpkg's own directory and status file"
            )
        shown = unexplained + [t for t in touched if t not in unexplained]
        findings.append(
            Finding(
                "package.changed",
                "The package managers' checksum lists changed since the baseline",
                COMPROMISE,
                band,
                summary,
                [],
                [context.change_ref("checksum_store", k, how) for how, k in shown[:20]],
                uncertain=context.uncertain("checksum_store"),
                variant="lists",
            )
        )
    return findings


DPKG_INFO = "/var/lib/dpkg/info"
DPKG_OWN = frozenset({DPKG_INFO, "/var/lib/dpkg/status"})
# pacman's database: a folder per package, NAME-[EPOCH:]VERSION-RELEASE, holding desc, files and
# mtree. An update removes the old version's folder and adds the new one's.
PACMAN_LOCAL = "/var/lib/pacman/local"
PACMAN_OWN = frozenset({PACMAN_LOCAL, PACMAN_LOCAL + "/ALPM_DB_VERSION"})


def _name_arch(key: str) -> tuple[str, str]:
    """A packages-section key ("name arch", or "name arch version" for kernels) as
    (name, architecture)."""
    parts = key.split(" ")
    return parts[0], parts[1] if len(parts) > 1 else ""


def _packages_changed(context: Context) -> set[tuple[str, str]]:
    """(name, architecture) of each package updated since the baseline (its version
    changed: a `touch` of its .list moves only its installed time), and of each one
    installed or removed when both package listings were whole (one cut short makes
    packages look removed)."""
    diff = context.changes("packages")
    if diff is None:
        return set()
    keys = [k for k, fields in diff["changed"].items() if "version" in fields]
    if diff.get("comparable", True):
        keys += [*diff["added"], *diff["removed"]]
    return {_name_arch(k) for k in keys}


def _pacman_folders(context: Context) -> set[str]:
    """pacman's database folders an update since the baseline accounts for: NAME-VERSION, for
    each version of a package updated (the one before and the one after), and of one installed or
    removed when both listings were whole."""
    diff = context.changes("packages")
    if diff is None:
        return set()
    folders = set()
    for key, fields in diff["changed"].items():
        versions = fields.get("version")
        if isinstance(versions, list):
            folders |= {f"{_name_arch(key)[0]}-{v}" for v in versions if isinstance(v, str)}
    if diff.get("comparable", True):
        for kind in ("added", "removed"):
            for key, item in diff[kind].items():
                if isinstance(item, dict) and isinstance(item.get("version"), str):
                    folders.add(f"{_name_arch(key)[0]}-{item['version']}")
    return folders


def _list_explained(
    path: str,
    updated: set[tuple[str, str]],
    installed: set[tuple[str, str]],
    folders: set[str] = frozenset(),
) -> bool:
    """Whether a changed checksum list is one dpkg or pacman rewrote for its own package's
    update. pacman's: the package's folder or a list in it, NAME-VERSION for a version the update
    took it from or to (`folders`), or the database's own folder and version file. dpkg's:
    <package>:<arch>.<kind> or <package>.<kind> in its info directory, matched by name and
    architecture (a list without one belongs to a package installed for a single
    architecture), or, with some package updated, the directory itself and its status
    file. rpm keeps one database for every package, so a change there can't be put down
    to one."""
    if not updated:
        return False
    if path in DPKG_OWN or path in PACMAN_OWN:
        return True
    if path.startswith(PACMAN_LOCAL + "/"):
        # The package's folder, or a list inside it: named by the package and its version.
        return path[len(PACMAN_LOCAL) + 1 :].split("/", 1)[0] in folders
    folder, _, name = path.rpartition("/")
    if folder != DPKG_INFO or "." not in name:
        return False
    stem = name.rsplit(".", 1)[0]
    if ":" in stem:
        package, arch = stem.split(":", 1)
        return (package, arch) in updated
    archs = {a for n, a in installed | updated if n == stem}
    return len(archs) == 1 and (stem, archs.pop()) in updated


# Character devices (major, minor) that give no access to anything: null,
# zero, full, random and urandom.
HARMLESS_DEVICES = ([1, 3], [1, 5], [1, 7], [1, 8], [1, 9])


@check(
    "files.privileged",
    "Set-user-ID, set-group-ID and capability files; device nodes out of place",
    variants=("device",),
)
def privileged(context: Context) -> list[Finding]:
    findings = []
    owners = _owners_known(context)
    # The scratch places and web roots are listed whole (unusual_file,
    # web_file), so the privileged search skips them: a set-user-ID shell in
    # /tmp is only there. Every listed file carrying privilege counts.
    candidates: dict[str, tuple[str, dict]] = {}
    for section in ("unusual_files", "web_files", "privileged_files"):
        for path, item in context.items(section).items():
            privileged = item.get("setuid") or item.get("setgid") or item.get("capabilities")
            if section == "privileged_files" or privileged:
                candidates[path] = (section, item)
    # A file can sit in a different section at the baseline (a scratch
    # place listed whole one time, cut short the next): it is new only if
    # no section had it then.
    added, removed, changed = set(), set(), {}
    for section in ("unusual_files", "web_files", "privileged_files"):
        diff = context.changes(section)
        if diff:
            added |= set(diff["added"])
            removed |= set(diff["removed"])
            changed[section] = diff["changed"]
    for path, (section, item) in sorted(candidates.items()):
        if "error" in item or path.startswith(SYSTEMD_OWN):
            continue  # a walk error (a coverage gap), or systemd's own placeholders
        special = item.get("setuid") or item.get("setgid")
        capabilities = str(item.get("capabilities") or "")
        root_capability = any(c in capabilities for c in ROOT_CAPABILITIES)
        device = item.get("type") in ("b", "c")
        if device and item.get("type") == "c" and item.get("device") in HARMLESS_DEVICES:
            # null, zero, full, random, urandom: daemons' chroots (Postfix's
            # /var/spool/postfix/dev) hold copies, and they grant nothing.
            continue
        outside = bool(item.get("place"))  # found outside the system directories
        unowned = not outside and owners and not item.get("package")
        is_new = path in added and path not in removed
        uncertain = context.uncertain(section)
        # More privilege on a file already listed: a capability added to
        # ping, a set-user-ID bit (dpkg doesn't record capabilities).
        gained = sorted(
            f
            for f in ("capabilities", "setuid", "setgid")
            if changed.get(section, {}).get(path, {}).get(f, [None, None])[1]
        )
        what = ", ".join(
            w
            for w in (
                "set-user-ID" if item.get("setuid") else "",
                "set-group-ID" if item.get("setgid") else "",
                f"capabilities {capabilities}" if capabilities else "",
                "a device node" if device else "",
                f"owner UID {item.get('uid')}" if special else "",
            )
            if w
        )
        if is_new:
            title, band = "A new privileged file since the baseline", "high"
        elif gained:
            title, band = f"A file gained {' and '.join(gained)} since the baseline", "high"
        elif outside and (special or root_capability or device):
            title, band = "A privileged file outside the system directories", "high"
        elif unowned and (special or root_capability):
            title, band = "A privileged file no package installed", "high"
        elif "capabilities_unreadable" in item:
            title, band = "A file whose capabilities can't be read", "medium"
        else:
            continue  # a package's own set-user-ID program: ordinary
        findings.append(
            Finding(
                "files.privileged",
                title,
                COMPROMISE,
                band,
                f"{path}: {what or 'privileged'}"
                + (f" (package {item['package']})" if item.get("package") else ""),
                [f"path:{path}"],
                [
                    context.change_ref(section, path, "added" if is_new else "changed")
                    if is_new or gained
                    else {"item": [section, path]}
                ],
                new=(is_new or bool(gained)) and context.new_since_previous(section, path),
                uncertain=uncertain if is_new or gained else None,
                # A device node carrying no privilege bit or capability of its own.
                variant="device" if device and not (special or capabilities) else None,
            )
        )
    return findings


@check("files.unowned", "Executables in system directories that no package installed")
def unowned(context: Context) -> list[Finding]:
    if not _owners_known(context):
        return []  # nothing can be called unowned when ownership wasn't loaded
    findings = []
    diff = context.changes("unowned_executables")
    added = diff["added"] if diff else {}
    for path, item in context.items("unowned_executables").items():
        generated = _generated(path)
        # Made by a package after install: reported apart, like /usr/local.
        local = bool(item.get("local")) or generated
        is_new = path in added
        # Reported on every analysis, not only when new: the baseline's own
        # bundle may never have been analysed.
        if is_new:
            band = "medium" if local else "high"
        else:
            band = "info" if local else "medium"
        findings.append(
            Finding(
                "files.unowned",
                (
                    "A new executable no package installed"
                    if is_new
                    else "An executable no package installed"
                )
                + (
                    " (made by a package after install)"
                    if generated
                    else " (in /usr/local or /opt)"
                    if local
                    else ""
                ),
                COMPROMISE,
                band,
                path + (f" (SHA-256 {item['sha256'][:16]}…)" if item.get("sha256") else ""),
                [f"path:{path}"],
                [
                    context.change_ref("unowned_executables", path, "added")
                    if is_new
                    else {"item": ["unowned_executables", path]}
                ],
                new=is_new and context.new_since_previous("unowned_executables", path),
            )
        )
    return findings
