"""Persistence (DESIGN.md §8.4): cron and at, systemd units and timers,
start-up scripts and shell start-up files, package-manager hooks and udev
rules; ★ /etc/ld.so.preload and the loader variables in any process."""

from __future__ import annotations

import re
from datetime import datetime

from checker.checks import COMPROMISE, Context, Finding, check
from checker.checks.packaged import (
    NEW_VARIANT,
    VARIANT,
    config_result,
    explains,
    from_new_package,
    mode_put_back,
    unverified_note,
    updated,
)

SECTIONS = ("cron", "systemd", "startup", "hooks")
# A change in any of these means what runs, or as whom.
CONTENT = {"content_sha256", "sha256", "target_sha256", "size", "link_target", "type"}
OWNERSHIP = {"mode", "uid", "gid"}
# Installed by packages, so updates change them: a change matters less.
VENDOR = ("/usr/lib/", "/lib/", "/usr/share/")
AT_SPOOLS = ("/var/spool/at/", "/var/spool/cron/atjobs/")
HOMES = ("/home/", "/root/")
LOADER = ("/etc/ld.so.preload", "/etc/ld.so.conf")


def _kind(section: str, path: str) -> str:
    """An added or changed file's variant: its section, with the loader's own configuration and
    queued at jobs told apart (they are other techniques than start-up files and cron)."""
    if section == "startup" and (path in LOADER or path.startswith("/etc/ld.so.conf.d/")):
        return "loader"
    if section == "cron" and path.startswith(AT_SPOOLS):
        return "at"
    return section


def _band(path: str, installing: bool) -> str:
    """High for the loader's own configuration; low for a file packages
    install when the package lists changed too (an update); else medium."""
    if path in LOADER:
        return "high"
    if path.startswith(VENDOR) and installing:
        return "low"
    return "medium"


def _installing(context: Context) -> bool:
    """Whether packages were installed or updated since the baseline (their
    checksum lists changed)."""
    diff = context.changes("checksum_store") or {}
    return any(diff.get(kind) for kind in ("added", "changed", "removed"))


def _in_home(path: str, item: dict) -> bool:
    # Collected from a home directory (wherever it is), or under /home, /root.
    return bool(item.get("home")) or path.startswith(HOMES)


def _is_file(item: dict) -> bool:
    return item.get("type") != "d"


SKEL = "/etc/skel/"


def _home_of(path: str, item: dict) -> str | None:
    """The home directory a file was collected from."""
    home = item.get("home")
    if isinstance(home, str) and home and path.startswith(home.rstrip("/") + "/"):
        return home.rstrip("/")
    if path.startswith("/root/"):
        return "/root"
    if path.startswith("/home/") and path.count("/") >= 3:
        return "/" + "/".join(path.split("/")[1:3])
    return None


def _raw_hash(item: dict | None) -> str | None:
    """The SHA-256 of the file's own bytes (never the sent text's, which may be masked)."""
    value = (item or {}).get("sha256")
    return value if isinstance(value, str) and len(value) == 64 else None


def _from_skel(context: Context, section: str, path: str, item: dict) -> bool:
    """A new account's start-up file, copied from /etc/skel as useradd -m does (DD.4):
    - in the home of an account added since the baseline, and owned by that account;
    - a home whose start-up files are all new since the baseline (not an existing home, where
      a stock .bash_profile could quietly stand in front of a hardened .profile), and not
      root's or "/";
    - a regular file, the same bytes as /etc/skel's at its place, which is the same at the
      baseline and now, and which no one else can write.
    Anything else is how a planted start-up file would show: not this (#275's reviews)."""
    home = _home_of(path, item)
    if section != "startup" or home in (None, "", "/", "/root"):
        return False
    rest = path[len(home) + 1 :]
    if not rest or ".." in rest.split("/") or item.get("type") != "-":
        return False
    diff = context.changes(section) or {}
    if diff.get("comparable") is not True:
        return False
    added = diff.get("added") or {}
    if any(p.startswith(home + "/") and p not in added for p in context.items(section)):
        return False  # a start-up file there from before: not a new home
    accounts = (context.changes("accounts") or {}).get("added") or {}
    owner = item.get("uid")
    if not any(
        isinstance(a, dict) and a.get("home") == home and a.get("uid") == owner
        for a in accounts.values()
    ):
        return False
    skel = SKEL + rest
    if skel in added or skel in (diff.get("changed") or {}):
        return False
    mode = item.get("mode")
    writable = not isinstance(mode, str) or not mode.isdigit() or int(mode, 8) & 0o022
    now = context.items(section).get(skel)
    return bool(not writable and _raw_hash(item) is not None and _raw_hash(item) == _raw_hash(now))


# Home files a collector looks for since it began saying what it looks for (a baseline that
# doesn't say looked for everything else in a home).
FIRST_LOOKED_FOR = {
    "files": [
        ".bash_aliases",
        # And A.5c's, which a baseline without a scope record didn't look for either.
        ".config/systemd/user.conf",
        ".local/state/omarchy/current/theme/hyprland.lua",
    ],
    "dirs": [
        ".bashrc.d", "bin", ".local/bin",
        ".config/hypr", ".local/state/hypr", ".local/state/default", ".config/default",
        ".local/state/omarchy/toggles/hypr", ".local/state/omarchy/workspace-layouts",
        ".config/systemd/user.conf.d", ".config/omarchy/hooks", ".config/environment.d",
        ".config/uwsm", ".local/share/wayland-sessions", ".local/share/xsessions",
    ],
}  # fmt: skip
# The system's start-up places a collector read before its scope named them (A.5c): files in
# any other a baseline's collector didn't read.
FIRST_SYSTEM = (
    "/etc/rc.local", "/etc/rc.d/rc.local", "/etc/environment", "/etc/security/pam_env.conf",
    "/etc/profile", "/etc/bashrc", "/etc/bash.bashrc", "/etc/bash.bash_logout", "/etc/zshrc",
    "/etc/zshenv", "/etc/zprofile", "/etc/zlogin", "/etc/zlogout", "/etc/csh.cshrc",
    "/etc/csh.login", "/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/profile.d", "/etc/zsh",
    "/etc/fish", "/etc/skel", "/etc/update-motd.d", "/etc/ld.so.conf.d", "/etc/init.d",
    "/etc/rc.d", "/etc/xdg/autostart",
)  # fmt: skip


# Omarchy's backups of a home's Hyprland files (hyprland.lua.bak.1793220217): not loaded, but
# only in ~/.config/hypr: elsewhere a ".bak" name runs all the same (bash sources every file in
# ~/.bashrc.d).
_BACKUP = re.compile(r"\.(lua|conf)\.bak(\.\d+)?$")


def _not_loaded(section: str, path: str, item: dict) -> bool:
    """A backup Omarchy keeps of a home's Hyprland file when it rewrites it: nothing loads it by
    that name (only a configuration file that names it would, and that file's change is
    judged). Also an example in Omarchy's hooks folder (.sample), which omarchy-hook never
    runs. Told by the start-up place the collector found it under (startup_dir), wherever that
    leads (a dotfiles link), and its name. Anything else there, a script the configuration runs
    included, is judged."""
    if section != "startup" or not _in_home(path, item):
        return False
    place = item.get("startup_dir")
    if place == ".config/hypr":
        return bool(_BACKUP.search(path))
    return place == ".config/omarchy/hooks" and path.endswith(".sample")


def _in_system(places, path: str) -> bool:
    return any(path == p or path.startswith(p.rstrip("/") + "/") for p in places)


def _in_scope(scope: dict, rest: str) -> bool:
    files, dirs = scope.get("files") or [], scope.get("dirs") or []
    return rest in files or any(rest.startswith(d + "/") for d in dirs)


def _newly_looked_for(context: Context, path: str, item: dict) -> str | None:
    """For a new home file the baseline's collector didn't look for, though this one does
    (~/.bash_aliases, ~/.bashrc.d before they were collected): "unseen", it says nothing about
    being new; "since", it was changed after the baseline all the same (its ctime), so it is
    judged, as uncertain. None: judged as any (a path reached through a link, say, which no
    scope names: #276's reviews)."""
    home = _home_of(path, item)
    baseline = context.baseline_snapshot
    now = context.snapshot.live.get("home_startup_scope")
    if baseline is None or not isinstance(now, dict):
        return None
    if home is None:
        # A system start-up place: one the baseline's collector read, or not.
        then = baseline.live.get("home_startup_scope")
        places = then.get("system") if isinstance(then, dict) else None
        if not isinstance(now.get("system"), list) or not _in_system(now["system"], path):
            return None
        if _in_system(places if isinstance(places, list) else FIRST_SYSTEM, path):
            return None  # read then too: new is new
        return _late(item, context)
    rest = path[len(home) + 1 :]
    then = baseline.live.get("home_startup_scope")
    if not _in_scope(now, rest):
        return None
    if isinstance(then, dict) and _in_scope(then, rest):
        return None  # looked for then too: new is new
    if not isinstance(then, dict) and not _in_scope(FIRST_LOOKED_FOR, rest):
        return None  # a baseline that didn't say looked for all the rest
    return _late(item, context)


def _target_first_hashed(fields: dict, current: dict) -> bool:
    """A link in a home's start-up folder whose target the baseline's collector didn't follow
    (before A.5c only a named file's was, ~/.bashrc): its hash now is a first look, not a
    change. A link whose target was followed then and not hashed stays judged."""
    old_target = fields["target_sha256"][0]
    old_resolved = fields["resolved"][0] if "resolved" in fields else current.get("resolved")
    return old_target is None and old_resolved is None and current.get("record") == "file"


def _late(item: dict, context: Context) -> str:
    """ "since" when a file changed after the baseline (its ctime), so it is judged all the same;
    else "unseen"."""
    changed, since = item.get("ctime"), context.baseline_time
    try:
        late = datetime.fromisoformat(str(changed)) > datetime.fromisoformat(str(since))
    except (TypeError, ValueError):
        late = True  # not known: judged
    return "since" if late else "unseen"


def _home_bin(path: str, item: dict) -> bool:
    """A file in a home's bin folder (~/bin, ~/.local/bin), which the stock start-up files put
    ahead of the system's on PATH."""
    return bool(item.get("home_bin"))


# Commands that handle passwords or privilege, or that an intruder wraps to hide what runs:
# named so in a home's bin folder, one is a takeover in every collection (John, 2026-11-29).
SENSITIVE_COMMANDS = frozenset({
    "sudo", "sudoedit", "su", "doas", "pkexec", "passwd", "chpasswd", "login", "runuser",
    "ssh", "scp", "sftp", "ssh-add", "ssh-agent", "ssh-keygen", "gpg", "gpg2", "kinit",
    "ls", "ps", "ss", "netstat", "top", "htop", "lsof", "who", "w", "last", "id", "whoami",
    "kill", "crontab", "systemctl", "journalctl", "iptables", "nft", "find", "grep", "ip",
    "mysql", "mariadb", "psql", "docker", "sshpass", "rpm", "dpkg", "sha256sum", "md5sum",
    "pgrep", "tcpdump", "aws", "vault", "kubectl",
})  # fmt: skip
SYSTEM_COMMAND_DIRS = frozenset(
    {"/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/snap/bin"}
)


def _system_names(context: Context) -> frozenset[str] | None:
    """The system's command names, or None when they aren't known whole (cut short, or none:
    a planted sudo mustn't read as named like nothing)."""
    commands = context.snapshot.live.get("system_commands")
    if not isinstance(commands, dict) or commands.get("truncated"):
        return None
    names = commands.get("names")
    if not isinstance(names, list) or not names:
        return None
    return frozenset(n for n in names if isinstance(n, str))


def _bin_tier(names: frozenset[str] | None, path: str, item: dict | None = None) -> str:
    """Its tier by name: "sensitive" (a privilege, password or hiding command's, whatever the
    system's names hold: #280's review), "system" (another system command's), "unknown" (the
    names weren't known whole), "same" (only a link to the system's own command of that name,
    ~/bin/ls -> /usr/bin/ls) or "other"."""
    name = path.rsplit("/", 1)[-1]
    resolved = (item or {}).get("resolved")
    if (
        isinstance(resolved, str)
        and resolved.rsplit("/", 1)[-1] == name
        and resolved.rsplit("/", 1)[0] in SYSTEM_COMMAND_DIRS
    ):
        return "same"
    if name in SENSITIVE_COMMANDS:
        return "sensitive"
    if names is None:
        return "unknown"
    return "system" if name in names else "other"


def _transient_scope(path: str) -> bool:
    # Every login and `systemd-run --scope` makes one: only services and
    # timers made at run time are a way to keep something running.
    return path.startswith("/run/systemd/transient/") and not path.endswith(
        (".service", ".timer", ".socket", ".path")
    )


@check("persistence.ld_preload", "/etc/ld.so.preload and loader variables in processes")
def ld_preload(context: Context) -> list[Finding]:
    findings = []
    item = context.items("startup").get("/etc/ld.so.preload")
    if item is not None and _is_file(item) and (item.get("size") or 0) > 0:
        findings.append(
            Finding(
                "persistence.ld_preload",
                "/etc/ld.so.preload loads a library into every program",
                COMPROMISE,
                "critical",
                f"/etc/ld.so.preload ({item.get('size')} bytes)",
                ["path:/etc/ld.so.preload"],
                [{"item": ["startup", "/etc/ld.so.preload"]}],
            )
        )
    for process in context.snapshot.live.get("processes", []):
        loader = process.get("loader_environment") or {}
        risky = {k: v for k, v in loader.items() if k in ("LD_PRELOAD", "LD_AUDIT")}
        if not risky:
            continue
        pid = process.get("pid")
        findings.append(
            Finding(
                "persistence.ld_preload",
                "A process runs with LD_PRELOAD or LD_AUDIT",
                COMPROMISE,
                "high",
                f"{process.get('comm')} (pid {pid}): "
                + ", ".join(f"{k}={v}" for k, v in sorted(risky.items())),
                [f"program:{process.get('comm')}", f"pid:{pid}"]
                + ([f"exe:{process.get('exe')}"] if process.get("exe") else []),
                [{"live": ["processes", pid]}],
            )
        )
    return findings


def _bin_finding(context, section, path, how, findings, unseen, names) -> bool:
    """A file in a home's bin folder that isn't one of the many tools users install there:
    named like a privilege or hiding command (reported in every collection by persistence.homes,
    so nothing here), like another system command (its own medium), or whose name can't be
    checked (medium). True when handled here; False for the low finding that holds the rest."""
    tier = _bin_tier(names, path, context.items(section).get(path))
    if tier == "sensitive":
        return True  # persistence.homes: in every collection, baseline or not
    if tier in ("other", "same"):
        return False
    name = path.rsplit("/", 1)[-1]
    findings.append(
        Finding(
            "persistence.changes",
            "A file in a home's bin folder is named like a system command"
            if tier == "system"
            else "A file in a home's bin folder (the system's commands weren't all recorded)",
            COMPROMISE,
            "medium",
            f"{path}: {how}; it may run instead of the system's {name} for that user"
            if tier == "system"
            else f"{path}: {how}",
            [f"path:{path}"],
            [context.change_ref(section, path, how)],
            new=context.new_since_previous(section, path),
            uncertain=(
                "the baseline's collector didn't look for it; it changed after the baseline"
                if unseen == "since"
                else context.uncertain(section)
            ),
            variant="home_bin_system" if tier == "system" else "home_bin_unchecked",
        )
    )
    return True


@check(
    "persistence.changes",
    "New and changed cron, systemd, start-up and hook files",
    needs_baseline=True,
    variants=(
        *SECTIONS,  # a file of that kind added or changed
        "loader",  # /etc/ld.so.preload, /etc/ld.so.conf and its folder
        "at",  # a queued at job
        VARIANT,
        NEW_VARIANT,
        "skel_copy",
        "home_bin",
        "home_bin_system",
        "home_bin_unchecked",
    ),
)
def changes(context: Context) -> list[Finding]:
    findings = []
    copied: list[tuple[str, str]] = []  # (section, path): a new home's copies of /etc/skel
    unlooked: list[str] = []  # home files the baseline's collector didn't look for
    in_bin: list[tuple[str, str, str]] = []  # (section, path, how): other files in homes' bins
    names = _system_names(context)
    explained: list[tuple[str, str, str, str, dict]] = []
    newly: list[tuple[str, str, str, str, dict]] = []
    installing = _installing(context)
    for section in SECTIONS:
        diff = context.changes(section)
        uncertain = context.uncertain(section)
        for path, item in diff["added"].items():
            if not _is_file(item) or _transient_scope(path) or _not_loaded(section, path, item):
                continue
            result = config_result(context, section, path)
            if explains(result, "added"):  # the distribution's own file, an update (#250)
                explained.append((section, path, "added", path, result))
                continue
            if from_new_package(result):  # its own, from a package new since the baseline
                newly.append((section, path, "added", path, result))
                continue
            if _from_skel(context, section, path, context.items(section).get(path) or item):
                copied.append((section, path))
                continue
            unseen = _newly_looked_for(context, path, item) if section == "startup" else None
            current = context.items(section).get(path) or item
            in_home_bin = section == "startup" and _home_bin(path, current)
            if unseen == "unseen" and not (
                in_home_bin
                and _bin_tier(names, path, current) in ("sensitive", "system", "unknown")
            ):
                unlooked.append(path)  # a system command's name is always judged
                continue
            if in_home_bin:
                if not _bin_finding(context, section, path, "added", findings, unseen, names):
                    in_bin.append((section, path, "added"))
                continue
            if unseen == "since":
                note = "the baseline's collector didn't look for it; it changed after the baseline"
            findings.append(
                Finding(
                    "persistence.changes",
                    f"A new {section} file",
                    COMPROMISE,
                    _band(path, installing),
                    path + unverified_note(result),
                    [f"path:{path}"],
                    [context.change_ref(section, path, "added")],
                    new=context.new_since_previous(section, path),
                    uncertain=note if unseen == "since" else uncertain,
                    variant=_kind(section, path),
                )
            )
        for path, fields in diff["changed"].items():
            current = context.items(section).get(path, {})
            if not _is_file(current) or _not_loaded(section, path, current):
                continue
            what = sorted(set(fields) & (CONTENT | OWNERSHIP))
            if "target_sha256" in what and _target_first_hashed(fields, current):
                what.remove("target_sha256")
            if not what:
                continue  # only its times or inode: touched, not changed
            if section == "startup" and _home_bin(path, current):
                if not _bin_finding(context, section, path, "changed", findings, None, names):
                    in_bin.append((section, path, "changed"))
                continue
            result = config_result(context, section, path)
            if explains(result, "changed") or mode_put_back(result, fields):
                explained.append((section, path, "changed", path, result))
                continue
            findings.append(
                Finding(
                    "persistence.changes",
                    f"A {section} file changed",
                    COMPROMISE,
                    _band(path, installing),
                    f"{path}: {', '.join(what)}" + unverified_note(result),
                    [f"path:{path}"],
                    [context.change_ref(section, path, "changed")],
                    new=context.new_since_previous(section, path),
                    uncertain=uncertain,
                    variant=_kind(section, path),
                )
            )
    if in_bin:
        paths = sorted(p for _, p, _ in in_bin)
        findings.append(
            Finding(
                "persistence.changes",
                "Files added or changed in homes' bin folders",
                COMPROMISE,
                "low",
                f"{len(paths)} file(s), none named like a system command (the names were "
                f"recorded whole): {', '.join(paths[:6])}"
                + (f" and {len(paths) - 6} more" if len(paths) > 6 else ""),
                [f"path:{p}" for p in paths],
                [context.change_ref(s_, p, how) for s_, p, how in in_bin],
                new=any(context.new_since_previous(s_, p) for s_, p, _ in in_bin),
                uncertain=context.uncertain("startup"),
                variant="home_bin",
            )
        )
    if unlooked:
        context.gaps.append(
            f"{len(unlooked)} start-up file(s) the baseline's collector didn't look for, "
            f"unchanged since the baseline (such as {sorted(unlooked)[0]}), aren't judged new: "
            "one that was there before isn't told apart from one added since; a new baseline "
            "compares them"
        )
    if copied:
        paths = sorted(p for _, p in copied)
        homes = sorted({_home_of(p, context.items(s).get(p) or {}) or "?" for s, p in copied})
        findings.append(
            Finding(
                "persistence.changes",
                "Start-up files copied from /etc/skel into new homes",
                COMPROMISE,
                "low",
                f"{len(paths)} file(s) in {', '.join(homes)}, each the same as /etc/skel's, which "
                f"is as it was at the baseline: {', '.join(paths[:6])}"
                + (f" and {len(paths) - 6} more" if len(paths) > 6 else ""),
                [f"path:{p}" for p in paths],
                [context.change_ref(s, p, "added") for s, p in copied],
                new=any(context.new_since_previous(s, p) for s, p in copied),
                uncertain=context.uncertain("startup"),
                variant="skel_copy",
            )
        )
    what = "Cron, systemd, start-up and hook files"
    if explained:
        findings.append(updated(context, "persistence.changes", what, explained))
    if newly:
        findings.append(updated(context, "persistence.changes", what, newly, new=True))
    return findings


@check("persistence.at_jobs", "Queued at jobs")
def at_jobs(context: Context) -> list[Finding]:
    findings = []
    for path, item in context.items("cron").items():
        name = path.rsplit("/", 1)[-1]
        if path.startswith(AT_SPOOLS) and _is_file(item) and not name.startswith("."):
            findings.append(
                Finding(
                    "persistence.at_jobs",
                    "A queued at job",
                    COMPROMISE,
                    "medium",
                    f"{path} (owner UID {item.get('uid')})",
                    [f"path:{path}"],
                    [{"item": ["cron", path]}],
                )
            )
    return findings


@check(
    "persistence.homes",
    "User units, autostart entries and lingering users",
    variants=("home_bin_shadow", "unit", "linger", "autostart"),
)
def homes(context: Context) -> list[Finding]:
    """Home files are hashes only by default (policy §7), so a first look
    can only name them; later analyses report any change."""
    findings = []
    names = _system_names(context)
    for path, item in sorted(context.items("startup").items()):
        if not _home_bin(path, item) or _bin_tier(names, path, item) != "sensitive":
            continue
        name = path.rsplit("/", 1)[-1]
        findings.append(
            Finding(
                "persistence.homes",
                "A file in a home's bin folder is named like a privilege or system command",
                COMPROMISE,
                "high",
                f"{path}: it may run instead of the system's {name} for that user, catching a "
                "password or hiding what runs",
                [f"path:{path}"],
                [{"item": ["startup", path]}],
                variant="home_bin_shadow",
            )
        )
    for path, item in context.items("systemd").items():
        if _in_home(path, item) and _is_file(item) and "/systemd/user" in path:
            findings.append(
                Finding(
                    "persistence.homes",
                    "A user's own systemd unit",
                    COMPROMISE,
                    "info",
                    path,
                    [f"path:{path}"],
                    [{"item": ["systemd", path]}],
                    variant="unit",
                )
            )
        elif path.startswith("/var/lib/systemd/linger/") and _is_file(item):
            user = path.rsplit("/", 1)[-1]
            findings.append(
                Finding(
                    "persistence.homes",
                    "A user's units start at boot (linger)",
                    COMPROMISE,
                    "low",
                    user,
                    [f"account:{user}"],
                    [{"item": ["systemd", path]}],
                    variant="linger",
                )
            )
    for path, item in context.items("startup").items():
        if _in_home(path, item) and _is_file(item) and "/.config/autostart/" in path:
            findings.append(
                Finding(
                    "persistence.homes",
                    "A user's autostart entry",
                    COMPROMISE,
                    "info",
                    path,
                    [f"path:{path}"],
                    [{"item": ["startup", path]}],
                    variant="autostart",
                )
            )
    return findings
