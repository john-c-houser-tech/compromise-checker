"""Software changes (DESIGN.md §8.11): packages installed or removed,
repositories and signing keys added, attack tools and compilers appearing,
packages installed system-wide with pip or npm.

Updates are routine: package changes are low, and informational when an
automatic updater ran them or a maintenance window covers them."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from checker import family
from checker.checks import COMPROMISE, Context, Finding, check, parse_time
from checker.checks.packaged import (
    VARIANT,
    config_result,
    explains,
    mode_put_back,
    seen_alike,
    updated,
)

ATTACK_TOOLS = {
    "nmap",
    "masscan",
    "zmap",
    "ncat",
    "nmap-ncat",
    "netcat-traditional",
    "proxychains",
    "proxychains4",
    "proxychains-ng",
    "chisel",
    "hydra",
    "medusa",
    "john",
    "hashcat",
    "sqlmap",
    "nikto",
    "responder",
    "impacket-scripts",
    "python3-impacket",
    "mimikatz",
    "sshuttle",
    "iodine",
    "dnscat2",
    "ligolo-ng",
}
# (cpp alone builds nothing; socat is left out: Kubernetes nodes need it.)
COMPILERS = {
    "gcc",
    "g++",
    "clang",
    "golang",
    "golang-go",
    "rustc",
    "cargo",
    "tcc",
    "build-essential",
}
# The automatic updaters' services (oneshot: systemd logs Starting… and
# Finished…, by unit name, or by description on older systemd). Not their
# timers (Started… at boot), nor PackageKit (apt starts it after any
# install), nor unattended-upgrades.service (a shutdown helper).
UPDATERS = (
    "apt-daily-upgrade.service",
    "Daily apt upgrade and clean activities",
    "dnf-automatic",
    "dnf automatic",
)
AFTER_RUN = timedelta(minutes=5)
RUN_LIMIT = timedelta(hours=4)
CLUSTER_GAP = timedelta(hours=6)
# Node.js's own package ships these in /usr/lib/node_modules.
BUNDLED_NODE = {"npm", "corepack"}
SHOWN = 8
# What makes a repository or key file's change real (not its times or inode).
MEANINGFUL = {"content_sha256", "sha256", "size", "mode", "uid", "gid", "link_target", "type"}
REPOSITORY_EXTENSIONS = (".list", ".sources", ".repo")
CONFIG_FILES = (
    "/etc/apt/sources.list",
    "/etc/dnf/",
    "/etc/yum.conf",
    "/etc/yum/vars/",
    "/etc/pacman.conf",
    "/etc/pacman.d/",
)
# The folders the collector lists whole (collector.REPOSITORY_DIRS): only a file there can be one
# the package manager skips. Every other repository file was named, by the collector's list or by
# a pacman.conf Include (anywhere: /etc/arch-mirrors, say), so pacman or apt or dnf reads it.
LISTED_FOLDERS = ("/etc/apt/sources.list.d/", "/etc/yum.repos.d/")
# The distributions' keyring packages, by the name their files in /usr/share/pacman/keyrings
# start with (archlinux.gpg, archlinux-trusted, archlinux-revoked), and the local ring's files
# pacman-key rewrites from them when one is installed or updated.
KEYRING_PACKAGES = {"archlinux-keyring": "archlinux", "omarchy-keyring": "omarchy"}
PACMAN_PACKAGE_KEYRINGS = "/usr/share/pacman/keyrings/"
PACMAN_LOCAL_RING = frozenset(
    "/etc/pacman.d/gnupg/" + n for n in ("pubring.gpg", "pubring.kbx", "trustdb.gpg")
)
KEYRING_MINUTES = 15  # the local ring's change, after the keyring package's install
MAX_ENTITIES = 200
UNSEEN_SHOWN = 40


def _name(key: str) -> str:
    """The package's name from its snapshot key: `name arch`, or
    `name arch version` for packages installed side by side."""
    return key.split(" ", 1)[0]


def _time(value) -> datetime | None:
    try:
        return datetime.fromtimestamp(float(value), UTC) if value is not None else None
    except (TypeError, ValueError, OverflowError):
        return None


def _unseen(context: Context, added: dict[str, dict]) -> set[str]:
    """The added packages that rpm's own record dates before a baseline whose collector couldn't
    read rpm's log: before 0.3.12 none did, and AlmaLinux 10's cloud image has its last installs
    only there. That date is the server's word, which root can set, so it changes only what is
    said of them: they keep the band of any package installed since (John, 2026-12-31). One that
    the check just before this one read the whole list without is said to be installed since, and
    so are attack tools and compilers."""
    then = context.baseline_snapshot
    section = then.sections.get("packages") if then is not None else None
    if section is None or not any(g.startswith("packages_pending") for g in section.gaps):
        return set()
    now = context.snapshot.sections.get("packages")
    at = parse_time(then.meta.get("host_time"))
    if now is None or not now.complete or at is None:
        return set()
    last = context.previous_snapshot.sections.get("packages") if context.previous_snapshot else None
    known = last.items if last is not None and last.complete else added
    return {
        key
        for key, item in added.items()
        if item.get("manager") == "rpm"
        and key in known
        and _name(key) not in ATTACK_TOOLS | COMPILERS
        and (t := _time(item.get("installed")))
        and t <= at
    }


def _updater_runs(context: Context) -> list[tuple[datetime, datetime]]:
    """(start, end) of each automatic updater run: a Starting… of an
    updater's service, to its Finished… (or four hours, if none)."""

    def updater(event) -> bool:
        what = str(event.fields.get("what") or "")
        return any(u.lower() in what.lower() for u in UPDATERS)

    finishes = [
        (str(e.fields.get("what")), t)
        for _, e in context.of("unit.finished")
        if updater(e) and (t := parse_time(e.corrected))
    ]
    runs = []
    for _, event in context.of("unit.starting"):
        start = parse_time(event.corrected)
        if not updater(event) or start is None:
            continue
        what = str(event.fields.get("what"))
        end = min(
            (t for w, t in finishes if w == what and start <= t <= start + RUN_LIMIT),
            default=start + RUN_LIMIT,
        )
        runs.append((start, end + AFTER_RUN))
    return runs


def _clusters(items: list[tuple[str, datetime | None]]) -> list[list[tuple[str, datetime | None]]]:
    """Installs grouped by when they happened (a gap of six hours starts a
    new group), so two patch nights are two findings; ones with no time
    are a group of their own."""
    timed = sorted((i for i in items if i[1] is not None), key=lambda i: i[1])
    groups: list[list[tuple[str, datetime | None]]] = []
    for item in timed:
        if groups and item[1] - groups[-1][-1][1] <= CLUSTER_GAP:
            groups[-1].append(item)
        else:
            groups.append([item])
    untimed = [i for i in items if i[1] is None]
    if untimed:
        groups.append(untimed)
    return groups


def _grouped(
    check_id, title, band, variant, names, refs, times, context, keys=(), labels=None, new=None,
    most=SHOWN,
):  # fmt: skip
    """`names` are the entities (package:NAME, as a whitelist rule names them); `labels`, if
    given, how the summary shows each (with its version, say)."""
    labels = labels or names
    shown = ", ".join(labels[:most]) + (
        f" and {len(labels) - most} more" if len(labels) > most else ""
    )
    first = min(times).isoformat() if times else None
    last = max(times).isoformat() if times else None
    return Finding(
        check_id,
        title,
        COMPROMISE,
        band,
        f"{len(names)}: {shown}",
        [f"package:{n}" for n in names[:MAX_ENTITIES]],
        refs[:50],
        first,
        last,
        new=any(context.new_since_previous("packages", k) for k in keys) if new is None else new,
        uncertain=context.uncertain("packages"),
        variant=variant,
        entities_complete=len(names) <= MAX_ENTITIES,
    )


@check(
    "software.packages",
    "Packages installed, removed or upgraded since the baseline",
    # It runs at the first collection too, for what needs no baseline: a package built on an
    # Omarchy machine under a name Omarchy's repository has (omarchy_name).
    variants=(
        "installed",
        "unseen",
        "removed",
        "upgraded",
        "automatic",
        "foreign",
        "replaced",
        "omarchy_name",
    ),  # fmt: skip
)
def packages(context: Context) -> list[Finding]:
    diff = context.changes("packages")
    if diff is None:
        # The first collection: nothing to compare with, but an Omarchy name is one at any time.
        foreign = family.foreign_packages(context.snapshot)
        taken, unread = _omarchy_taken(context, foreign)
        if unread:
            context.gaps.append(unread)
        # Novelty against the previous collection, as later: a baseline taken again is
        # reanalysed with no comparison, and what was said before isn't new.
        before = context.previous_snapshot
        foreign_before = (
            {_name(k) for k in family.foreign_packages(before)} if before is not None else set()
        )
        return [
            _omarchy_named(context, k, foreign, None, foreign_before)
            for k in sorted(k for k in foreign if _name(k) in taken)
        ]
    findings = []
    runs = _updater_runs(context)
    # pacman's packages built on the machine (the AUR's) or installed from a file: nothing signed
    # backs them, so they are said apart, and no updater's run or maintenance window explains
    # them (the Arch and Omarchy plan, decision 3).
    foreign = family.foreign_packages(context.snapshot)
    # A package that came from a repository at the baseline and is now one built on the machine,
    # under the same name (pacman knows a package by its name: a rebuild for "any" replaces the
    # x86_64 one): an unsigned package replaced a signed one (pacman -U of a rebuilt openssh,
    # say). Medium, and said whether or not its version changed.
    was = context.baseline_snapshot
    signed_then, unknown_then = _signed(was) if was is not None else (set(), set())
    replaced = sorted(k for k in foreign if _name(k) in signed_then)
    unjudged = sorted(k for k in foreign if _name(k) in unknown_then and k not in replaced)
    if unjudged:
        # The baseline didn't record how these were installed (a collector from before, or a
        # record without it): whether a signed package was replaced can't be seen.
        context.gaps.append(
            f"replacement by a local build not judged for {len(unjudged)} package"
            f"{'s' if len(unjudged) != 1 else ''}: the baseline doesn't record how"
            " they were installed (a new baseline does)"
        )
    items = context.items("packages")
    # On Omarchy, one built on the machine under a name Omarchy's repository has: an unsigned
    # package in the place of one Omarchy signs (decision 3, A.5b). Medium, while it is there;
    # the names come from the controller (checker.official), since the server's copy of the list
    # is its own to change.
    taken, unread = _omarchy_taken(context, foreign)
    if unread:
        context.gaps.append(unread)
    named = sorted(k for k in foreign if _name(k) in taken and k not in replaced)
    # One finding a package, so a rule naming one hides that one only (a rule for these must
    # name the package: checker.whitelist).
    # A package already there under another key (its architecture changed, x86_64 to any) isn't
    # newly installed: only a replacement of a signed one is said then (just above).
    removed_names = {_name(k) for k in diff["removed"]}
    added = (k for k in diff["added"] if k in foreign and k not in replaced and k not in named)
    for k in sorted(k for k in added if _name(k) not in removed_names):
        findings.append(
            _grouped(
                "software.packages",
                "A package built on the machine or installed from a file since the baseline",
                "low",
                "foreign",
                [_name(k)],
                [context.change_ref("packages", k, "added")],
                [t] if (t := _time(diff["added"][k].get("installed"))) else [],
                context,
                [k],
                labels=[_labelled(k, foreign)],
            )
        )
    before = context.previous_snapshot
    foreign_before = (
        {_name(k) for k in family.foreign_packages(before)} if before is not None else set()
    )
    for k in replaced:
        how = "changed" if k in diff["changed"] else "added" if k in diff["added"] else None
        findings.append(
            _grouped(
                "software.packages",
                "A package from a repository replaced by one built on the machine or installed"
                " from a file",
                "medium",
                "replaced",
                [_name(k)],
                [context.change_ref("packages", k, how) if how else {"item": ["packages", k]}],
                [t] if (t := _time((items.get(k) or {}).get("installed"))) else [],
                context,
                [k],
                labels=[_labelled(k, foreign)],
                # Its validation, kept apart from the compared records, may be all that changed:
                # new unless the previous collection had it built on the machine already.
                new=_name(k) not in foreign_before,
            )
        )
    findings += [_omarchy_named(context, k, foreign, diff, foreign_before) for k in named]
    listed = {
        k: item
        for k, item in sorted(diff["added"].items())
        if _name(k) != "gpg-pubkey"  # a signing key: software.repository
        and k not in foreign
    }
    unseen = _unseen(context, listed)
    if unseen:
        keys = sorted(unseen)
        findings.append(
            _grouped(
                "software.packages",
                "Packages the baseline couldn't show",
                "low",
                "unseen",
                [_name(k) for k in keys],
                [context.change_ref("packages", k, "added") for k in keys],
                [t for k in keys if (t := _time(listed[k].get("installed")))],
                context,
                keys,
                most=UNSEEN_SHOWN,  # they're there to be looked through
            )
        )
    installed = [(k, _time(i.get("installed"))) for k, i in listed.items() if k not in unseen]
    for group in _clusters(installed):
        keys = [k for k, _ in group]
        times = [t for _, t in group if t is not None]
        # Every one dated, and inside an updater's run.
        automatic = len(times) == len(group) and all(
            any(start <= t <= end for start, end in runs) for t in times
        )
        findings.append(
            _grouped(
                "software.packages",
                "Packages installed since the baseline"
                + (" (by the automatic updater)" if automatic else ""),
                "info" if automatic else "low",
                "automatic" if automatic else "installed",
                [_name(k) for k in keys],
                [context.change_ref("packages", k, "added") for k in keys],
                times,
                context,
                keys,
            )
        )
    removed = sorted(diff["removed"])
    if removed and diff.get("comparable", True):
        findings.append(
            _grouped(
                "software.packages",
                "Packages removed since the baseline",
                "low",
                "removed",
                [_name(k) for k in removed],
                [context.change_ref("packages", k, "removed") for k in removed],
                [],
                context,
                removed,
            )
        )
    upgraded = sorted(k for k, fields in diff["changed"].items() if "version" in fields)
    if upgraded:
        times = [
            t
            for k in upgraded
            if (t := _time((context.items("packages").get(k) or {}).get("installed")))
        ]
        findings.append(
            _grouped(
                "software.packages",
                "Packages upgraded since the baseline",
                "info",
                "upgraded",
                [_name(k) for k in upgraded],
                [context.change_ref("packages", k, "changed") for k in upgraded],
                times,
                context,
                upgraded,
            )
        )
    return findings


def _omarchy_named(context: Context, key: str, foreign, diff, foreign_before) -> Finding:
    """The finding for a package built on an Omarchy machine under a name Omarchy's repository
    has; `diff` is None at the first collection."""
    item = context.items("packages").get(key) or {}
    return _grouped(
        "software.packages",
        "A package built on the machine or installed from a file under a name Omarchy's"
        " repository has",
        "medium",
        "omarchy_name",
        [_name(key)],
        [context.change_ref("packages", key, "added")]
        if diff is not None and key in diff["added"]
        else [{"item": ["packages", key]}],
        [t] if (t := _time(item.get("installed"))) else [],
        context,
        [key],
        labels=[_labelled(key, foreign)],
        new=_name(key) not in foreign_before,
    )


def _omarchy_taken(context: Context, foreign: dict[str, str | None]) -> tuple[set[str], str]:
    """(the foreign packages' names Omarchy's repository has, why that couldn't be judged) on an
    Omarchy machine with packages built on it; nothing to judge elsewhere."""

    def omarchy(taken) -> bool:
        host = taken.sections.get("host") if taken is not None else None
        os_item = (host.items.get("os") if host is not None else None) or {}
        return isinstance(os_item, dict) and os_item.get("id") == "omarchy"

    # The baseline's word too: a server that now says it is Arch is still judged as Omarchy.
    if not foreign or not (omarchy(context.snapshot) or omarchy(context.baseline_snapshot)):
        return set(), ""
    asked = (context.official or {}).get("omarchy_names")
    if isinstance(asked, dict) and isinstance(asked.get("taken"), list):
        return {n for n in asked["taken"] if isinstance(n, str)}, ""
    why = (
        str(asked.get("unread"))[:200]
        if isinstance(asked, dict) and asked.get("unread")
        else "this collection wasn't checked against the signed packages (verify off, or not run)"
    )
    return set(), f"local builds under Omarchy's package names not judged: {why}"


def _labelled(key: str, foreign: dict[str, str | None]) -> str:
    """A package as a summary shows it: its name and version, what pacman never puts in either
    shown as "?" (a version of "1 and 40 more" mustn't read as the checker's own count)."""
    version = foreign.get(key)
    return (
        f"{family.plain(_name(key))} {family.plain(version)}"
        if version
        else family.plain(_name(key))
    )


def _signed(snapshot) -> tuple[set[str], set[str]]:
    """The names of a snapshot's pacman packages that came from a repository (any validation but
    a local build's: family.local_build), and of those whose validation isn't recorded (a
    collector from before kept none)."""
    builds = (snapshot.live or {}).get("package_builds")
    builds = builds if isinstance(builds, dict) else {}
    section = snapshot.sections.get("packages")
    signed, unknown = set(), set()
    for key, item in (section.items if section is not None else {}).items():
        if not isinstance(item, dict) or item.get("manager") != "pacman":
            continue
        build = builds.get(key)
        validation = build.get("validation") if isinstance(build, dict) else None
        if not isinstance(validation, str):
            unknown.add(_name(key))
        elif not family.local_build(validation):
            signed.add(_name(key))
    return signed, unknown - signed


def _keyring_updates(context: Context) -> dict[str, datetime | None]:
    """The distributions' keyring packages updated since the baseline (or installed, when both
    package listings were whole), with when the new version was installed."""
    packages = context.changes("packages")
    keys = [k for k, fields in packages["changed"].items() if "version" in fields]
    if packages.get("comparable", True):
        keys += list(packages["added"])
    items = context.items("packages")
    return {
        _name(k): _time((items.get(k) or {}).get("installed"))
        for k in keys
        if _name(k) in KEYRING_PACKAGES
    }


def _keyring_update(
    keyrings: dict[str, datetime | None], path: str, how: str, item: dict[str, Any]
) -> str | None:
    """The keyring package whose update a signing-key change is: one of its own files in
    /usr/share/pacman/keyrings (archlinux.gpg, archlinux-trusted…), or the local ring rewritten
    (changed, not added) within KEYRING_MINUTES of its install, as its hook's pacman-key does.
    A key added by hand (pacman-key --add, a file dropped among the packages') stays a finding."""
    if path.startswith(PACMAN_PACKAGE_KEYRINGS):
        name = path[len(PACMAN_PACKAGE_KEYRINGS) :]
        for package, prefix in KEYRING_PACKAGES.items():
            if package in keyrings and name in (
                f"{prefix}.gpg",
                f"{prefix}-trusted",
                f"{prefix}-revoked",
            ):
                return package
        return None
    if path not in PACMAN_LOCAL_RING or how != "changed":
        return None
    changed = parse_time(item.get("ctime"))
    for package, installed in sorted(keyrings.items()):
        if (
            changed
            and installed
            and timedelta(0) <= changed - installed <= timedelta(minutes=KEYRING_MINUTES)
        ):
            return package
    return None


@check(
    "software.repository",
    "New or changed package repositories and signing keys",
    needs_baseline=True,
    variants=("repository", "key", "order", "signatures", "above", VARIANT),
)
def repositories(context: Context) -> list[Finding]:
    """Repository and key files added, or changed in content or ownership
    (an upgrade rewriting a file unchanged is no change); keys rpm imported
    into its own database (gpg-pubkey packages). Files apt and dnf don't
    read (`.rpmnew`, `.save`, `.dpkg-dist`…) are low. A keyring update's own changes are
    information (_keyring_update). A repository file its distribution's own signed package
    explains as an update counts into one low finding (checker.checks.packaged; John,
    2026-12-26); a signing key never does. pacman's repositories: one added above others, a
    change in their order, package signatures no longer required (_pacman_sources)."""
    diff = context.changes("software_files")
    findings = _pacman_sources(context)
    keyrings = _keyring_updates(context)
    explained: list[tuple[str, str, str, str, dict]] = []
    for how in ("added", "changed"):
        for path, item in diff[how].items():
            current = context.items("software_files").get(path, item)
            if current.get("type") == "d":
                continue
            if how == "changed" and not set(item) & MEANINGFUL:
                continue
            key = current.get("record") == "signing_key"
            by = _keyring_update(keyrings, path, how, current) if key else None
            if by:
                findings.append(
                    Finding(
                        "software.repository",
                        f"A package signing key was {how} with a keyring package's update",
                        COMPROMISE,
                        "info",
                        f"{path} ({by} installed or updated)",
                        [f"path:{path}"],
                        [context.change_ref("software_files", path, how)],
                        new=context.new_since_previous("software_files", path),
                        uncertain=context.uncertain("software_files"),
                        variant="key",
                    )
                )
                continue
            result = (
                config_result(context, "software_files", path)
                if not key and seen_alike(context, path)
                else None
            )
            if explains(result, how) or (how == "changed" and mode_put_back(result, item)):
                explained.append(("software_files", path, how, path, result))
                continue
            read = (
                key
                or path.endswith(REPOSITORY_EXTENSIONS)
                or path.startswith(CONFIG_FILES)
                or not path.startswith(LISTED_FOLDERS)
            )
            findings.append(
                Finding(
                    "software.repository",
                    (
                        f"A package signing key was {how}"
                        if key
                        else f"A package repository was {how}"
                    )
                    + ("" if read else " (a file the package manager doesn't read)"),
                    COMPROMISE,
                    "medium" if read else "low",
                    path,
                    [f"path:{path}"],
                    [context.change_ref("software_files", path, how)],
                    new=context.new_since_previous("software_files", path),
                    uncertain=context.uncertain("software_files"),
                    variant="key" if key else "repository",
                )
            )
    if explained:
        findings.append(
            updated(context, "software.repository", "Package repository files", explained)
        )
    for package, item in context.changes("packages")["added"].items():
        if _name(package) != "gpg-pubkey":
            continue
        findings.append(
            Finding(
                "software.repository",
                "A signing key was imported into rpm's database",
                COMPROMISE,
                "medium",
                f"gpg-pubkey {item.get('version')}",
                ["package:gpg-pubkey"],
                [context.change_ref("packages", package, "added")],
                new=context.new_since_previous("packages", package),
                uncertain=context.uncertain("packages"),
                variant="key",
            )
        )
    return findings


# pacman's built-in defaults, for what neither a repository nor [options] sets (as pacman 7.1's
# pacman-conf prints them for a pacman.conf without SigLevel).
SIG_DEFAULTS = {
    "package": "Required",
    "package_trust": "TrustedOnly",
    "database": "Required",
    "database_trust": "TrustedOnly",
}
_PACKAGE_RANK = {"Never": 0, "Optional": 1, "Required": 2}


def _unsigned(levels: dict[str, str]) -> list[str]:
    """What lets a package in without a valid, trusted signature: a package level of Never or
    Optional, or TrustAll for packages. The database's (Arch's default is Optional) isn't."""
    weak = []
    if levels["package"] in ("Never", "Optional"):
        weak.append(f"package signatures {levels['package']}")
    if levels["package_trust"] == "TrustAll":
        weak.append("any key trusted (TrustAll)")
    return weak


def _weaker(now: dict[str, str], was: dict[str, str] | None) -> bool:
    """Whether a repository's package checks are weaker now than they were (None: it is new):
    a lower package level (Never below Optional below Required), or TrustAll where it wasn't."""
    if was is None:
        return True
    rank = _PACKAGE_RANK.get
    return (rank(now["package"], 2) < rank(was["package"], 2)) or (
        now["package_trust"] == "TrustAll" != was["package_trust"]
    )


def _repositories(
    items: dict[str, dict[str, Any]],
) -> tuple[list[str], dict[str, tuple[list[str], bool, dict[str, str]]], int]:
    """(the repositories in pacman's order, {repository: (what lets unsigned packages in, whether
    that comes from [options], its merged levels)}, how many more weren't sent). As pacman merges
    them: each aspect from the repository's own SigLevel where it sets it, else [options]', else
    the default."""
    options_item = items.get("[options]") or {}
    options = (
        options_item.get("sig_level") if isinstance(options_item.get("sig_level"), dict) else {}
    )
    order = sorted(
        (k for k, v in items.items() if k != "[options]" and isinstance(v.get("position"), int)),
        key=lambda k: items[k]["position"],
    )
    weak = {}
    for name in order:
        own = items[name].get("sig_level")
        own = own if isinstance(own, dict) else {}
        levels = {a: own.get(a) or options.get(a) or d for a, d in SIG_DEFAULTS.items()}
        unsigned = _unsigned(levels)
        mine = _unsigned({a: own.get(a) or d for a, d in SIG_DEFAULTS.items()})
        weak[name] = (unsigned, bool(unsigned) and not mine, levels)
    more = options_item.get("more")
    return order, weak, more if isinstance(more, int) else 0


def _pacman_sources(context: Context) -> list[Finding]:
    """pacman installs a package from the first repository that has it, so a repository added
    above others takes over every package it names (high: `above`), a change in the order moves
    packages to another repository (medium), a repository removed (Arch's core, say) stops its
    updates (low). A repository letting packages in without a valid signature where it didn't is
    high (`signatures`). When more repositories stand than were sent, an added one could be
    above any of them: high. Nothing is compared when the baseline didn't read them."""
    baseline = context.baseline_snapshot
    before = baseline.sections.get("package_sources") if baseline else None
    current = context.snapshot.sections.get("package_sources")
    if before is None or not before.items or current is None or not current.items:
        return []  # not read now or then (an older collector, a partial collection)
    was, was_weak, _ = _repositories(before.items)
    now, now_weak, more = _repositories(context.items("package_sources"))
    uncertain = context.uncertain("package_sources") or context.uncertain("software_files")
    findings = []

    def found(title, band, summary, key, how, variant, ref=None):
        findings.append(
            Finding(
                "software.repository",
                title,
                COMPROMISE,
                band,
                summary,
                ["path:/etc/pacman.conf", f"repository:{key[1:-1]}"],
                [context.change_ref("package_sources", ref or key, how)],
                new=context.new_since_previous("package_sources", ref or key),
                uncertain=uncertain,
                variant=variant,
            )
        )

    for name in now:
        if name in was:
            continue
        above = [w for w in was if w in now and now.index(w) > now.index(name)]
        if above or more:
            ahead = ", ".join(above[:4]) if above else f"the {more} repositories not sent"
            found(
                "A pacman repository was added above others",
                "high",
                f"{name} comes before {ahead}: its packages are installed first",
                name,
                "added",
                "above",
            )
        else:
            found(
                "A pacman repository was added",
                "medium",
                f"{name}, last",
                name,
                "added",
                "repository",
            )
    for name in was:
        if name not in now and not more:
            found(
                "A pacman repository was removed",
                "low",
                f"{name}: its updates no longer come",
                name,
                "removed",
                "order",
            )
    kept_was = [w for w in was if w in now]
    kept_now = [n for n in now if n in was]
    if kept_was != kept_now:
        # One whose place among them changed: the first that isn't where it was, among them.
        was_rank = {w: i for i, w in enumerate(kept_was)}
        shifted = [n for i, n in enumerate(kept_now) if was_rank[n] != i]
        placed = context.changes("package_sources")["changed"]
        moved = next((n for n in shifted if "position" in placed.get(n, {})), shifted[0])
        found(
            "pacman's repositories are in another order",
            "medium",
            f"now {', '.join(kept_now[:6])}; was {', '.join(kept_was[:6])}",
            moved,
            "changed",
            "order",
        )
    diff = context.changes("package_sources")
    # Whose signature levels changed (a repository moved in the order isn't one of them).
    touched = {*diff["added"], *(k for k, f in diff["changed"].items() if "sig_level" in f)}
    for name in now:
        unsigned, from_options, levels = now_weak[name]
        if not unsigned or not _weaker(levels, was_weak[name][2] if name in was_weak else None):
            continue
        # The item whose change did it: the repository's own, else [options]'.
        ref = name if name in touched or "[options]" not in touched else "[options]"
        found(
            "A pacman repository's packages need no valid signature now",
            "high",
            f"{name}: {', '.join(unsigned)}" + (" (from [options])" if from_options else ""),
            name,
            "changed" if ref in before.items else "added",
            "signatures",
            ref=ref,
        )
    return findings


@check(
    "software.tools",
    "Attack and tunnelling tools, or compilers, installed since the baseline",
    needs_baseline=True,
    variants=("attack_tool", "compiler"),
)
def tools(context: Context) -> list[Finding]:
    diff = context.changes("packages")
    findings = []
    for key, item in diff["added"].items():
        name = _name(key)
        if name in ATTACK_TOOLS:
            title, band, variant = (
                "An attack or tunnelling tool was installed",
                "medium",
                "attack_tool",
            )
        elif name in COMPILERS:
            title, band, variant = "A compiler was installed", "low", "compiler"
        else:
            continue
        when = _time(item.get("installed"))
        findings.append(
            Finding(
                "software.tools",
                title,
                COMPROMISE,
                band,
                f"{name} {item.get('version') or ''}".strip(),
                [f"package:{name}"],
                [context.change_ref("packages", key, "added")],
                when.isoformat() if when else None,
                when.isoformat() if when else None,
                new=context.new_since_previous("packages", key),
                uncertain=context.uncertain("packages"),
                variant=variant,
            )
        )
    return findings


@check(
    "software.global", "Python and Node packages installed system-wide by hand", needs_baseline=True
)
def global_packages(context: Context) -> list[Finding]:
    diff = context.changes("global_packages")
    added: list[tuple[str, dict[str, Any]]] = sorted(
        (k, v)
        for k, v in diff["added"].items()
        if not (k.startswith("node: ") and k.split(": ", 1)[1] in BUNDLED_NODE)
    )
    if not added:
        return []
    names = [k.split(": ", 1)[1] for k, _ in added]
    shown = ", ".join(names[:SHOWN]) + (
        f" and {len(names) - SHOWN} more" if len(names) > SHOWN else ""
    )
    return [
        Finding(
            "software.global",
            "Packages installed system-wide with pip or npm since the baseline",
            COMPROMISE,
            "low",
            f"{len(names)}: {shown}",
            [f"package:{n}" for n in names[:MAX_ENTITIES]],
            [context.change_ref("global_packages", k, "added") for k, _ in added[:50]],
            new=any(context.new_since_previous("global_packages", k) for k, _ in added),
            uncertain=context.uncertain("global_packages"),
            entities_complete=len(names) <= MAX_ENTITIES,
        )
    ]
