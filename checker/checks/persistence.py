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
    own_when_first_read,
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


def _ships(path: str) -> bool:
    """Where packages put files: what a unit's link leads to there is package.changed's too."""
    return path.startswith("/usr/") and not path.startswith("/usr/local/")


def _followed(item: dict) -> bool:
    return "target_sha256" in item or "target_ctime" in item


# What tells that the file a link leads to changed: its hash, or, for one that isn't hashed (a
# second name, a size or a name the collector refuses), its change time; or that a link on the
# way there was moved to another file.
OF_TARGET = {"target_sha256", "target_ctime", "resolved"}


def _unread(item: dict) -> bool:
    return item.get("hash_skipped") is not None


def _moved(fields: dict, current: dict) -> bool:
    """A link that leads to another file though it says the same: one on the way was changed.
    Not one whose files are both hashed and the same."""
    return (
        current.get("type") == "l"
        and "link_target" not in fields
        and all(fields.get("resolved") or [None])
        and ("target_sha256" in fields or "target_sha256" not in current)
    )


def _own_target(item: dict) -> bool:
    """False for a link that leads to a file elsewhere. A signed package vouches for where its
    link points, never for that file."""
    return not _followed(item) or _ships(str(item.get("resolved") or ""))


def _band_of(context: Context, path: str, item: dict, what: list | None, installing: bool) -> str:
    """The band of a new (`what` is None) or changed file. The loader's own files first, and what
    a link in their place leads to: always high."""
    startup = context.items("startup")
    if path in LOADER or any((startup.get(p) or {}).get("resolved") == path for p in LOADER):
        return "high"
    if _nobody_s(context, path, item):
        return "medium"
    return _link_band(path, item, what, installing)


def _link_band(path: str, current: dict, what: list | None, installing: bool) -> str:
    """The band with what a link leads to counted: by that file alone if only it changed, else
    by whichever of the two is worse."""
    if what is not None and "resolved" in what:  # a link on the way there was moved (_moved)
        return "medium"
    if not _followed(current) or (what is not None and not OF_TARGET & set(what)):
        return _band(path, installing)
    target = "low" if installing and _ships(str(current.get("resolved") or "")) else "medium"
    if what is not None and set(what) <= OF_TARGET:
        return target
    return target if _band(path, installing) == "low" else _band(path, installing)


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
UNLOOKED_SHOWN = 20  # files named in the note of those a baseline's collector didn't look for
# The notes on them. The fleet page knows them by these words: seeing more isn't seeing less.
UNLOOKED = (
    "{} file(s) the baseline's collector didn't look for, "
    "unchanged since the baseline, aren't judged new: one that was there before isn't "
    "told apart from one added since. A new baseline accepts them as they are, so look "
    "through them first: "
)
UNLOOKED_OWN = (
    "{} more file(s) the baseline's collector didn't look for are the same "
    "as in their signed packages"
)
UNLOOKED_PACKAGED = (
    "{} more file(s) the baseline's collector didn't look for belong to "
    "installed packages, by the server's own records"
)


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

# The places of systemd's read since 0.3.12, which a baseline without a systemd_scope didn't have.
_PLACES = ("/etc", "/run", "/usr/local/lib", "/usr/lib")
_BOOT_KINDS = ("tmpfiles.d", "modules-load.d", "modprobe.d", "binfmt.d")
BOOT_VENDOR = tuple(f"/usr/lib/{kind}/" for kind in _BOOT_KINDS)
NEW_UNIT_PLACES = {
    "dirs": [".config/systemd/user.attached"],
    "system": [
        "/etc/systemd/system.attached", "/run/systemd/system.attached", "/etc/xdg/systemd/user",
        "/usr/local/share/systemd/user", "/usr/share/systemd/user",
        "/usr/lib/systemd/system-shutdown", "/usr/lib/systemd/system-sleep",
        *(f"{p}/environment.d" for p in _PLACES),
        *(
            f"{p}/systemd/{who}-environment-generators" for p in _PLACES
            for who in ("system", "user")
        ),
        *(
            f"{p}/systemd/{name}" for p in _PLACES[1:]
            for name in ("system.conf", "user.conf", "system.conf.d", "user.conf.d")
        ),
        *(f"{p}/{kind}" for p in _PLACES for kind in _BOOT_KINDS),
    ],
}  # fmt: skip


# The files the collector looks for by name (its CRON_FILES, STARTUP_FILES and HOOK_FILES;
# systemd's own were read by no baseline that needs this, but in /etc).
NAMED_FILES = frozenset((
    "/etc/crontab", "/etc/anacrontab", "/etc/cron.allow", "/etc/cron.deny", "/etc/at.allow",
    "/etc/at.deny", "/etc/systemd/system.conf", "/etc/systemd/user.conf", "/etc/sddm.conf",
    "/etc/gdm/custom.conf", "/etc/gdm3/custom.conf", "/etc/apt/apt.conf", "/etc/dpkg/dpkg.cfg",
    "/etc/dnf/dnf.conf", "/etc/yum.conf", "/etc/pacman.conf",
    *(p for p in FIRST_SYSTEM if not p.endswith((".d", "/zsh", "/fish", "/skel", "/autostart"))),
))  # fmt: skip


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
    being new; "since", it was changed after the baseline all the same (its ctime), or its date
    isn't known, so it is judged, as uncertain. None: judged as any (a path reached through a
    link, say, which no scope names: #276's reviews)."""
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


def _behind_link(context: Context, item: dict) -> str | None:
    """The same for a file behind a folder that is a link, followed since 0.3.12."""
    if context.baseline_snapshot is None or _followed_links(context):
        return None
    return _late(item, context)


def _refused_then(context: Context, section: str, path: str, item: dict) -> str | None:
    """The same for a file the baseline's collector looks for by name but recorded nothing of, as
    it has a second name (/etc/crontab, before 0.3.12)."""
    then = context.baseline_snapshot and context.baseline_snapshot.sections.get(section)
    if not then or path not in NAMED_FILES or _followed_links(context):
        return None
    if not {f"unreadable_file: {p}" for p in (path, item.get("resolved"))} & set(then.gaps):
        return None
    return _late(item, context)


def _new_unit_place(context: Context, path: str, item: dict) -> str | None:
    """The same for a systemd file, in a place the baseline's collector didn't read."""
    now = context.snapshot.live.get("systemd_scope")
    if context.baseline_snapshot is None or not isinstance(now, dict):
        return None
    if folder := item.get("unit_folder"):  # one that systemd was told to look in
        known = context.baseline_snapshot.sections.get("unit_folders")
        return None if known and folder in known.items else _late(item, context)
    then = context.baseline_snapshot.live.get("systemd_scope")
    home = _home_of(path, item)

    def read(scope: dict) -> bool:
        if home is not None:
            return _in_scope(scope, path[len(home) + 1 :])
        return _in_system(scope.get("system") or [], path)

    unread = not read(then) if isinstance(then, dict) else read(NEW_UNIT_PLACES)
    return _late(item, context) if read(now) and unread else None


# systemd's own links, each as its package has it, and where it leads. An update can make them
# again, so their dates are new. Every baseline's collector read the folder, whose files are judged
# in their own place: that link adds none. The other is as old as its file. John, 2026-12-31.
USER_UNITS, MODULES = "/etc/xdg/systemd/user", "/etc/modules-load.d/modules.conf"
SYSTEMD_LINKS = {
    USER_UNITS: ("../../systemd/user", "/etc/systemd/user"),
    MODULES: ("../modules", "/etc/modules"),
}


def _systemd_s_link(path: str, item: dict, result: dict | None) -> bool:
    """One of those, its text and where it leads as listed here, not compared with the package:
    through any other link it could be led elsewhere later. Not against what the package check
    found, where there was one."""
    result = result or {}
    return (
        item.get("type") == "l"
        and (item.get("link_target"), item.get("resolved")) == SYSTEMD_LINKS.get(path)
        and result.get("outcome") in (None, "not_checked", "matched")
        and not (result.get("older_than_baseline") or result.get("older_than_seen"))
    )


def _nobody_s(context: Context, path: str, item: dict) -> bool:
    """A file in the vendor folders of what is applied at boot, or one a link leads to,
    that the collector named as no package's: no update brought it."""
    unowned = context.snapshot.live.get("unowned_boot_files") or {}
    return path in unowned.get("paths", []) or (
        _followed(item) and item.get("resolved") in unowned.get("linked_unowned", [])
    )


def _package_s_by_record(context: Context, path: str) -> bool:
    """A file in the vendor folders of what is applied at boot that a package owns, by the
    server's own records. Whether it's still as the package has it is package.changed's."""
    unowned = context.snapshot.live.get("unowned_boot_files") or {}
    return (
        path.rpartition("/")[0] + "/" in BOOT_VENDOR  # systemd reads no folder below them
        and unowned.get("complete") is True
        and path not in unowned.get("paths", [])
    )


def _package_s_target(context: Context, item: dict) -> bool:
    """The same for the file a unit's link leads to (podman's generators, dracut's services),
    if the collector looked it up and found its package. It doesn't for a home's link."""
    unowned = context.snapshot.live.get("unowned_boot_files") or {}
    target = str(item.get("resolved") or "")
    return (
        "target_sha256" in item
        and _ships(target)
        and unowned.get("complete") is True
        and target in unowned.get("linked", [])
    )


def _followed_links(context: Context) -> bool:
    """Whether the baseline's collector followed the system's links (since 0.3.12): it says so in
    two modules' scopes, as one of them can fail."""
    live = context.baseline_snapshot.live if context.baseline_snapshot else {}
    scopes = [live.get(name) for name in ("systemd_scope", "home_startup_scope")]
    return any(isinstance(scope, dict) and scope.get("links") is True for scope in scopes)


def _target_first_hashed(context: Context, path: str, fields: dict, current: dict) -> bool:
    """A link whose target the baseline's collector recorded nothing of: its hash or its change
    time now is a first look, not a change. Never one a collector made that followed them all
    (0.3.12). An older one hashed what a home's links led to where it said so (`resolved`), and
    said where some of the system's led, with nothing of what was there."""
    if _followed_links(context):
        return False

    def then(key: str):
        return fields[key][0] if key in fields else current.get(key)

    if then("target_sha256") is not None or then("target_ctime") is not None:
        return False
    if "target_sha256" not in fields:
        return True  # not hashed now either
    if _in_home(path, current):
        return then("resolved") is None and current.get("record") == "file"
    return "resolved" not in fields or fields["resolved"][0] is None


def _late(item: dict, context: Context) -> str:
    """ "since" when a file changed after the baseline (its ctime), or when that can't be told (no
    date, as under /run), so it is judged all the same; else "unseen". `_when` says which."""
    times = [item.get("ctime")]
    if item.get("target_ctime"):  # a unit's link: the file it leads to counts as well
        times.append(item["target_ctime"])
    try:
        since = datetime.fromisoformat(str(context.baseline_time))
        late = any(datetime.fromisoformat(str(t)) > since for t in times)
    except (TypeError, ValueError):
        late = True  # not known: judged
    return "since" if late else "unseen"


def _when(context: Context, path: str, item: dict) -> str:
    """What is known of when a file judged as "since" came. /run is made again at each boot, so a
    date there says nothing of the baseline (John, 2026-12-31). Only the words differ: it is
    judged, as anyone could put one there."""
    in_run = str(item.get("resolved") or "").startswith("/run/")
    if path.startswith("/run/") or (in_run and item.get("type") != "l"):
        times = []  # there, or in a home that is a link to there
    else:
        times = [item.get("ctime"), None if in_run else item.get("target_ctime")]
    try:
        since = datetime.fromisoformat(str(context.baseline_time))
        if any(datetime.fromisoformat(str(t)) > since for t in times if t):
            return "it changed after the baseline"
    except (TypeError, ValueError):
        pass
    return "whether it was there then isn't known"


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


_TRANSIENT = re.compile(r"/run/(?:user/[0-9]+/)?systemd/transient/")
# The folders of a signed-in account's systemd in memory, each file of which is judged itself.
_IN_MEMORY = re.compile(
    r"(/run/user/[0-9]+/systemd/)"
    r"(?:user\.control|transient|generator\.early|user|user\.attached|generator|generator\.late)/"
)
_STARTS = (".service", ".timer", ".socket", ".path")


def _transient_scope(path: str) -> bool:
    """A scope systemd made for a login, or its settings: every login and `systemd-run --scope`
    makes one. Only services and timers made at run time are a way to keep something running."""
    made = _TRANSIENT.match(path)
    if made is None:
        return False
    unit, _, setting = path[made.end() :].partition("/")
    if setting:  # a folder of settings belongs to its unit: x.service.d/y.conf says what x starts
        return (
            unit.endswith(".d")
            and not unit.removesuffix(".d").endswith(_STARTS)
            and setting.endswith(".conf")
            and "/" not in setting
        )
    return not unit.endswith(_STARTS)


def _made_by_systemd(context: Context, path: str, item: dict) -> bool:
    """A unit in memory for a signed-in account that says nothing new, by what the collector saw
    in it (made_from): it starts nothing, or is made of an autostart entry that is judged itself
    or a D-Bus service of a package's. Also a link to another unit in that memory that is judged
    there: to a file, as what is in a folder goes by the names the link gives it."""
    own = _IN_MEMORY.match(path)
    if own is None:
        return False
    if item.get("type") == "l":
        target = str(item.get("resolved") or "")
        there = (context.items("systemd").get(target) or {}).get("type")
        inside = _IN_MEMORY.match(target)
        return (
            there == "-"
            and inside is not None
            and inside[1] == own[1]
            and not _transient_scope(target)
        )
    if _transient_scope(path):
        return True
    made_from = item.get("made_from")
    if made_from == "dbus":
        services = context.snapshot.live.get("dbus_services") or {}
        return services.get("complete") is True and item.get("made_from_file") not in (
            None, *(services.get("unowned") or ())
        )  # fmt: skip
    return made_from in ("nothing", "autostart")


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
    item = context.items(section).get(path) or {}
    tier = _bin_tier(names, path, item)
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
                f"the baseline's collector didn't look for it; {_when(context, path, item)}"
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
    unlooked: list[str] = []  # files the baseline's collector didn't look for
    unlooked_own = 0  # and how many more of them are their signed packages' own
    unlooked_packaged = 0  # or a package's, by the server's records
    in_bin: list[tuple[str, str, str]] = []  # (section, path, how): other files in homes' bins
    names = _system_names(context)
    to_packages: list[tuple[str, str]] = []  # links whose packaged targets an update changed
    explained: list[tuple[str, str, str, str, dict]] = []
    newly: list[tuple[str, str, str, str, dict]] = []
    installing = _installing(context)
    for section in SECTIONS:
        diff = context.changes(section)
        uncertain = context.uncertain(section)
        for path, item in diff["added"].items():
            if not _is_file(item) or _transient_scope(path) or _not_loaded(section, path, item):
                continue
            if _made_by_systemd(context, path, item):
                continue
            result = config_result(context, section, path)
            unseen = None
            if item.get("reached_from"):
                unseen = _behind_link(context, item)
            elif section == "startup":
                unseen = _newly_looked_for(context, path, item)
            elif section == "systemd":
                unseen = _new_unit_place(context, path, item)
            unseen = unseen or _refused_then(context, section, path, item)
            if (context.items(section).get(path) or {}).get("devices_only") is True:
                continue  # /run's list of this kernel's devices, made again at each boot
            own_target = _own_target(item)
            if (
                own_target
                and (unseen == "unseen" or (unseen and installing))
                and _package_s_by_record(context, path)
            ):
                unlooked_packaged += 1
                continue
            if own_target and (
                explains(result, "added")  # the distribution's own file, an update (#250)
                or (section == "systemd" and unseen == "since" and own_when_first_read(result))
            ):
                explained.append((section, path, "added", path, result))
                continue
            if (
                unseen == "since"
                and not own_target
                and (own_when_first_read(result) or _systemd_s_link(path, item, result))
                and _late({"ctime": item.get("target_ctime")}, context) == "unseen"
            ):
                # Its package's link (Ubuntu's modules.conf) was made again, as an update does; the
                # file it leads to, as old as the baseline, is named.
                unlooked.append(f"{item.get('resolved')} (through {path})")
                continue
            if own_target and from_new_package(
                result
            ):  # its own, from a package new since the baseline
                newly.append((section, path, "added", path, result))
                continue
            if _from_skel(context, section, path, context.items(section).get(path) or item):
                copied.append((section, path))
                continue
            current = context.items(section).get(path) or item
            in_home_bin = section == "startup" and _home_bin(path, current)
            if (
                unseen
                and path == USER_UNITS
                and _systemd_s_link(path, item, result)
                and not own_when_first_read(result)  # counted as its package's, unchanged
            ):
                continue
            if unseen == "unseen" and not (
                in_home_bin
                and _bin_tier(names, path, current) in ("sensitive", "system", "unknown")
            ):
                # A system command's name is always judged.
                if own_target and own_when_first_read(result):
                    unlooked_own += 1
                else:
                    unlooked.append(path)
                continue
            if in_home_bin:
                if not _bin_finding(context, section, path, "added", findings, unseen, names):
                    in_bin.append((section, path, "added"))
                continue
            if unseen == "since":
                note = (
                    f"the baseline's collector recorded nothing of it; {_when(context, path, item)}"
                )
            findings.append(
                Finding(
                    "persistence.changes",
                    f"A new {section} file",
                    COMPROMISE,
                    _band_of(context, path, current, None, installing),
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
            if _made_by_systemd(context, path, current):
                continue
            if current.get("devices_only") is True:
                continue
            what = sorted(set(fields) & (CONTENT | OWNERSHIP))
            if not what and _unread(current):
                # Never hashed, so its change time is all that tells of an edit.
                what = ["target_ctime" if current.get("type") == "l" else "ctime"]
                what = [w for w in what if w in fields and w in current]
            first = bool({"target_sha256", "target_ctime"} & set(what)) and _target_first_hashed(
                context, path, fields, current
            )
            if _moved(fields, current):
                what = sorted({*what, "resolved"})
            late = None
            if section == "systemd" or (first and current.get("target_ctime")):
                late = _late({"ctime": current.get("target_ctime")}, context)
            packaged = _package_s_target(context, current)
            if first and late != "since":
                what = [w for w in what if w not in OF_TARGET]
                if late and not what:  # a unit's link: named, as a file first read now is
                    if packaged:
                        unlooked_packaged += 1
                    else:
                        unlooked.append(path)
            if packaged and installing and what == ["target_sha256"]:
                to_packages.append((section, path))  # what is there is package.changed's
                continue
            if not what:
                continue  # only its times or inode: touched, not changed
            if section == "startup" and _home_bin(path, current):
                if not _bin_finding(context, section, path, "changed", findings, None, names):
                    in_bin.append((section, path, "changed"))
                continue
            result = config_result(context, section, path)
            if not OF_TARGET & set(what) and (
                explains(result, "changed") or mode_put_back(result, fields)
            ):
                explained.append((section, path, "changed", path, result))
                continue
            findings.append(
                Finding(
                    "persistence.changes",
                    f"A {section} file changed",
                    COMPROMISE,
                    _band_of(context, path, current, what, installing),
                    f"{path}: {', '.join(what)}"
                    + (
                        ", the only sign of an edit, as the file isn't read"
                        f" ({current.get('hash_skipped')})"
                        if set(what) <= {"ctime", "target_ctime"}
                        else ""
                    )
                    + unverified_note(result),
                    [f"path:{path}"],
                    [context.change_ref(section, path, "changed")],
                    new=context.new_since_previous(section, path),
                    uncertain=uncertain,
                    variant=_kind(section, path),
                )
            )
    for section in SECTIONS:
        paths = sorted(p for s_, p in to_packages if s_ == section)
        if not paths:
            continue
        findings.append(
            Finding(
                "persistence.changes",
                f"Files of packages that {section} links lead to were updated",
                COMPROMISE,
                "low",
                f"{len(paths)} link(s), each to a file an installed package owns by the server's"
                f" own records, with packages updated since the baseline: {', '.join(paths[:6])}"
                + (f" and {len(paths) - 6} more" if len(paths) > 6 else ""),
                [f"path:{p}" for p in paths],
                [context.change_ref(section, p, "changed") for p in paths],
                new=any(context.new_since_previous(section, p) for p in paths),
                uncertain=context.uncertain(section),
                variant=section,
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
        shown = sorted(unlooked)[:UNLOOKED_SHOWN]
        more = len(unlooked) - len(shown)
        context.gaps.append(
            UNLOOKED.format(len(unlooked))
            + ", ".join(shown)
            + (f" and {more} more" if more else "")
        )
    if unlooked_own:
        context.gaps.append(UNLOOKED_OWN.format(unlooked_own))
    if unlooked_packaged:
        context.gaps.append(UNLOOKED_PACKAGED.format(unlooked_packaged))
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
        in_memory = _IN_MEMORY.match(path) is not None and not _made_by_systemd(context, path, item)
        if _is_file(item) and (in_memory or (_in_home(path, item) and "/systemd/user" in path)):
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


def _listed(names: list) -> str:
    names = list(dict.fromkeys(str(name) for name in names))
    return ", ".join(names[:-1]) + " and " + names[-1] if len(names) > 1 else names[0]


@check("persistence.unit_folders", "Folders systemd was told to load services from")
def unit_folders(context: Context) -> list[Finding]:
    """A variable can make systemd load services from any folder. No server tried has one. The
    XDG ones of an account's own systemd are left out: desktops use them, and the units in the
    folders they name are judged like any (John, 2027-01-01)."""
    findings = []
    baseline = context.baseline_snapshot
    looked = baseline is not None and "unit_folders" in baseline.sections
    before = baseline.sections["unit_folders"].items if looked else {}
    for path, item in sorted(context.items("unit_folders").items()):
        known = (before.get(path) or {}).get("told") or []
        told = [
            (whose, variable) for whose, variable in item.get("told") or []
            if str(variable).startswith("SYSTEMD_") and [whose, variable] not in known
        ]  # fmt: skip
        if not told:
            continue
        whose = [
            "the server" if who == "server"
            else "every account" if who == "every account"
            else f"the account with UID {who}"
            for who, _ in told
        ]  # fmt: skip
        since = (
            "new since the baseline" if looked
            else "the baseline's check didn't look for this" if baseline
            else "there is no baseline to compare with"
        )  # fmt: skip
        where = path if path.startswith("/") else "a folder whose name systemd can't show"
        how = "changed" if path in before else "added"
        findings.append(
            Finding(
                "persistence.unit_folders",
                "systemd was told to load services from another folder",
                COMPROMISE,
                "high" if looked else "medium",
                f"systemd also looks for services in {where}, for {_listed(whose)}, as"
                f" {_listed([v for _, v in told])} says: {since}",
                [f"path:{path}"],
                [context.change_ref("unit_folders", path, how)]
                if looked
                else [{"item": ["unit_folders", path]}],
                new=context.new_since_previous("unit_folders", path),
            )
        )
    return findings
