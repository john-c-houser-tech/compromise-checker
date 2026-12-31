"""What a pacman package declares about its files' modes and owners beyond its file list (the
Arch and Omarchy plan, A.6), so package.changed doesn't report what the package itself set.

Arch's packages list their files as root's, 0755 or 0644, and set the rest after installing:
systemd-tmpfiles' rules (`z /var/log/journal 2755 root systemd-journal`), which systemd applies
at boot and pacman's hook after each install, and Postfix's own table, /etc/postfix/postfix-files
(`$command_directory/postdrop:f:root:$setgid_group:2755`), which `postfix set-permissions` applies.
nginx hands its temporary folders to its worker account itself when it starts.

The collector sends a declaration file only when it is exactly its package's, by the SHA-256 in
pacman's database on the server, and not overridden by a file of the same name in /etc or /run:
the same trust the mode and owner it explains already have, since both come from that database
(checking package files off the server, against the signed packages, is a later step of the
plan). A declaration explains only its own package's files, and only from a package installed
from a repository, never one built on the machine (family.local_build). One declaration must
match the file's whole state now: its mode, and its owner and group by number, through the
snapshot's accounts (a name given twice explains nothing). It never explains a regular file
gaining set-user-ID, or set-group-ID unless Postfix's own table declares it with the group.
systemd-tmpfiles uses the first line for a path, so only that one counts.

On the RHEL family, a package's own service can set the mode of its folders too: see
opened_by_its_service."""

from __future__ import annotations

import fnmatch
import re
import stat
from dataclasses import dataclass, field
from typing import Any

from checker import family

TMPFILES = re.compile(r"/usr/lib/tmpfiles\.d/[^/]+\.conf")
POSTFIX_FILES = "/etc/postfix/postfix-files"
TMPFILES_DIRS = (
    "/etc/tmpfiles.d",
    "/run/tmpfiles.d",
    "/usr/local/lib/tmpfiles.d",
    "/usr/lib/tmpfiles.d",
)
# tmpfiles types that set a path's mode and owner: create (d, D, e, f, F, v, q, Q, …) or adjust
# (z, and Z for everything under it too).
_TYPES = set("dDefFvqQzZ")
# Postfix's compiled-in settings on Arch, as postfix-files names them; a server that moves them
# in main.cf gets no explanation (its findings stay).
_POSTFIX = {
    "$command_directory": "/usr/bin",
    "$daemon_directory": "/usr/lib/postfix/bin",
    "$queue_directory": "/var/spool/postfix",
    "$data_directory": "/var/lib/postfix",
    "$meta_directory": "/etc/postfix",
    "$config_directory": "/etc/postfix",
    "$sendmail_path": "/usr/bin/sendmail",
    "$newaliases_path": "/usr/bin/newaliases",
    "$mailq_path": "/usr/bin/mailq",
    "$manpage_directory": "/usr/share/man",
    "$shlib_directory": "/usr/lib/postfix",
}
_POSTFIX_ACCOUNTS = {"$mail_owner": "postfix", "$setgid_group": "postdrop"}
# nginx's temporary folders, which it gives its worker account when it starts as root.
_NGINX_TEMP = re.compile(r"^/var/lib/nginx/(?:client-body|proxy|fastcgi|uwsgi|scgi)$")
_WEB_ACCOUNTS = {"http", "www-data", "nginx"}


@dataclass(frozen=True)
class Declared:
    package: str | None  # None: it explains nothing, only takes the path (a blocker)
    mode: int | None  # permission bits (07777); None: not set
    user: str | None
    group: str | None
    below: bool = False  # tmpfiles' Z: everything under the path too
    setgid: bool = False  # may give a regular file set-group-ID (Postfix's table only)


BLOCKER = Declared(None, None, None, None)
# tmpfiles' lines for ACLs and attributes, and the cleaning exclusions, are kept apart from the
# others for a path: they neither take it nor set a mode or owner.
_APART = set("aAhHxX")


def _octal(text: str) -> int | None:
    return int(text, 8) if re.fullmatch(r"[0-7]{3,4}", text) else None


def _plain(where: str) -> bool:
    """An absolute path as pacman lists it: no specifiers, globs, quoting, or . and .. parts."""
    if not where.startswith("/") or any(c in where for c in '%*?["\\$'):
        return False
    parts = where.strip("/").split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _quoted(line: Any) -> bool:
    fields = line.split() if isinstance(line, str) else []
    return len(fields) > 1 and any(c in fields[1] for c in "\"'\\")


def _pattern(where: str) -> str:
    """A shell pattern for what a path with specifiers or globs could name."""
    return re.sub(r"%.", "*", where.rstrip("/") or "/")


def tmpfiles_line(line: str, package: str | None) -> tuple[str, Declared] | None:
    """(the path, what the line declares there): a blocker unless the line is a plain,
    unconditional mode or owner from `package`; None for a line kept apart or with no path."""
    fields = line.split()
    if len(fields) < 2 or not fields[0] or fields[0][0] in _APART:
        return None
    kind, where = fields[0][0], fields[1].rstrip("/") or "/"
    mode_field, user, group = (fields[2:5] + ["-", "-", "-"])[:3]
    if package is None or kind not in _TYPES or not _plain(where):
        return where, BLOCKER
    if kind == "Z" and where.count("/") < 3:
        return where, BLOCKER  # Z /usr, Z /var/lib: too far for anything to be explained by it
    if any(f.startswith((":", "~")) for f in (mode_field, user, group)):
        return where, BLOCKER  # only when creating, or a mask on what is there: not one state
    mode = None if mode_field == "-" else _octal(mode_field)
    if mode is None and mode_field != "-":
        return where, BLOCKER
    declared = Declared(
        package,
        mode,
        None if user == "-" else user,
        None if group == "-" else group,
        below=kind == "Z",
    )
    if declared.mode is None and declared.user is None and declared.group is None:
        return where, BLOCKER
    return where, declared


def postfix_line(line: str, package: str) -> tuple[str, Declared] | None:
    fields = line.split(":")
    if len(fields) < 5:
        return None
    name, _, owner, group, mode_field = fields[:5]
    head, sep, tail = name.partition("/")
    if head not in _POSTFIX:
        return None
    where = _POSTFIX[head] + (sep + tail if sep else "")
    if not _plain(where):
        return None
    mode = None if mode_field == "-" else _octal(mode_field)
    user = None if owner == "-" else _POSTFIX_ACCOUNTS.get(owner, owner)
    grp = None if group == "-" else _POSTFIX_ACCOUNTS.get(group, group)
    if any(a is not None and a.startswith("$") for a in (user, grp)):
        return where, BLOCKER
    return where, Declared(package, mode, user, grp, setgid=True)


@dataclass
class Declarations:
    paths: dict[str, Declared]  # the line in force for each path
    patterns: list[str]  # lines with specifiers or globs: they may take any path they match
    # Postfix's own table, path by path: it may give a program set-group-ID, and confirms a
    # tmpfiles line of Postfix's that says the same (Arch's postfix.conf does: A.6's proof).
    postfix: dict[str, Declared] = field(default_factory=dict)

    def applying(self, path: str, package: str) -> Declared | None:
        """The declaration in force for `path`: its own line, or else the nearest folder above's
        when that is a Z line. None when there is none, or when it isn't `package`'s, or a
        pattern could name the path or a folder between."""
        where = path
        while True:
            if any(fnmatch.fnmatchcase(where, p) for p in self.patterns):
                return None
            found = self.paths.get(where)
            if found is not None:
                if where != path and not found.below:
                    return None
                return found if found.package == package else None
            if where.count("/") <= 1:
                return None
            where = where.rsplit("/", 1)[0]


def _priority(where: str) -> int:
    folder = where.rsplit("/", 1)[0]
    return TMPFILES_DIRS.index(folder) if folder in TMPFILES_DIRS else len(TMPFILES_DIRS)


def declarations(snapshot: Any) -> Declarations:
    """What a package declares, path by path: systemd-tmpfiles reads its files in the order of
    their names, one of a name in /etc or /run hiding the others, and uses the first line for a
    path; Postfix's table comes after, for paths tmpfiles doesn't name."""
    files = (snapshot.live or {}).get("declared_states")
    found = Declarations({}, [])
    if not isinstance(files, dict):
        return found
    signed = repository_packages(snapshot)
    tmpfiles: dict[str, str] = {}
    for where, entry in files.items():
        if not isinstance(where, str) or not isinstance(entry, dict) or where == POSTFIX_FILES:
            continue
        if entry.get("unreadable") is not None or not isinstance(entry.get("lines"), list):
            tmpfiles = {}  # what one couldn't read may say anything: tmpfiles explains nothing
            break
        name = where.rsplit("/", 1)[-1]
        if name not in tmpfiles or _priority(where) < _priority(tmpfiles[name]):
            tmpfiles[name] = where
    else:
        for name in sorted(tmpfiles):
            entry = files[tmpfiles[name]]
            package = entry.get("package")
            trusted = (
                package
                if isinstance(package, str)
                and package in signed
                and TMPFILES.fullmatch(tmpfiles[name])
                else None
            )
            if any(_quoted(line) for line in entry["lines"]):
                # A quoted or escaped path (none of Arch's files has one) isn't decoded here:
                # which path it takes isn't known, so tmpfiles explains nothing.
                return Declarations({}, [])
            for line in entry["lines"]:
                parsed = tmpfiles_line(line, trusted) if isinstance(line, str) else None
                if parsed is None:
                    continue
                where, declared = parsed
                if _plain(where):
                    found.paths.setdefault(where, declared)
                else:
                    found.patterns.append(_pattern(where))
    table = files.get(POSTFIX_FILES)
    if isinstance(table, dict) and table.get("package") == "postfix" and "postfix" in signed:
        for line in table.get("lines") or []:
            parsed = postfix_line(line, "postfix") if isinstance(line, str) else None
            if parsed is not None:
                found.postfix.setdefault(parsed[0], parsed[1])
                found.paths.setdefault(parsed[0], parsed[1])
    if not tmpfiles and any(
        isinstance(e, dict) and e.get("unreadable") is not None for e in files.values()
    ):
        found.paths = {}  # tmpfiles' lines unknown: even Postfix's could be taken by one
    return found


def repository_packages(snapshot: Any) -> set[str]:
    """The names of pacman packages whose recorded validation isn't a local build's."""
    builds = (snapshot.live or {}).get("package_builds")
    section = snapshot.sections.get("packages")
    names = set()
    for key, item in (section.items if section is not None else {}).items():
        if not isinstance(item, dict) or item.get("manager") != "pacman":
            continue
        build = builds.get(key) if isinstance(builds, dict) else None
        validation = build.get("validation") if isinstance(build, dict) else None
        if isinstance(validation, str) and not family.local_build(validation):
            names.add(key.split(" ", 1)[0])
    return names


def _id(snapshot: Any, section: str, name: str | None) -> int | None:
    """The number of an account or group by name, only when the name is given once."""
    if name is None:
        return None
    if name.isdigit():
        return int(name)
    items = snapshot.sections.get(section)
    items = items.items if items is not None else {}
    if f"{name} #2" in items:
        return None
    number = (items.get(name) or {}).get("uid" if section == "accounts" else "gid")
    return number if isinstance(number, int) and not isinstance(number, bool) else None


def explained(
    path: str, item: dict[str, Any], found: Declarations, snapshot: Any, signed: set[str]
) -> bool:
    """Whether every difference of this package file is its own package's declared state: one
    declaration sets each field that differs, and its mode, owner and group are the file's now."""
    results = set(item.get("results") or [item.get("result")])
    if not results or results - {"mode", "owner", "group"}:
        return False
    uid, gid, now = item.get("uid"), item.get("gid"), item.get("now_mode")
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (uid, gid)):
        return False  # a collector from before sent no state to match
    try:
        bits, kind = stat.S_IMODE(int(str(now), 8)), stat.S_IFMT(int(str(now), 8))
        expected = int(str(item.get("expected_mode") or now), 8)
    except ValueError:
        return False
    if "mode" in results and stat.S_IFMT(expected) != kind:
        return False  # its type changed: never a declared mode
    package = item.get("package")
    if package not in signed:
        return False
    if package in _NGINX and _NGINX_TEMP.fullmatch(path) and results == {"owner"}:
        # nginx gives them its worker account and leaves the group (chown(path, user, -1)).
        return uid in _web_ids(snapshot, "accounts")
    d = found.applying(path, package)
    if d is None:
        return False
    if ("mode" in results and d.mode is None) or ("owner" in results and d.user is None):
        return False
    if "group" in results and d.group is None:
        return False
    if d.mode is not None and d.mode != bits:
        return False
    if d.user is not None and _id(snapshot, "accounts", d.user) != uid:
        return False
    if d.group is not None and _id(snapshot, "groups", d.group) != gid:
        return False
    gained = bits & ~stat.S_IMODE(expected) if "mode" in results else 0
    if kind == stat.S_IFREG and gained & stat.S_ISUID:
        return False  # set-user-ID on a program: never explained
    if kind == stat.S_IFREG and gained & stat.S_ISGID and not (d.setgid and d.group):
        # Set-group-ID on a program only as Postfix's own table declares it, with a group: the
        # line in force (Arch's postfix.conf) and the table must say the same mode, owner and
        # group (Copilot, #427: a table line without a group would otherwise match itself).
        table = found.postfix.get(path)
        return (
            package == "postfix"
            and d.group is not None
            and table is not None
            and (table.mode, table.user, table.group)
            == (
                d.mode,
                d.user,
                d.group,
            )
        )
    return True


_NGINX = {"nginx", "nginx-mainline"}


def _web_ids(snapshot: Any, section: str) -> set[int]:
    return {i for n in _WEB_ACCOUNTS if (i := _id(snapshot, section, n)) is not None} | {0}


# --- rpm packages: a service's own folders ---------------------------------------------------

_SERVICE_UNIT = re.compile(r"/usr/lib/systemd/system/([A-Za-z0-9_.@:-]+\.service)")
# Where systemd reads the system's units (not a user's): the folder, then what is in it.
_SYSTEM_UNITS = re.compile(
    r"(/(?:etc|run|usr/local/lib|usr/lib|lib)/systemd/"
    r"(?:system|system\.attached|system\.control|transient|generator(?:\.early|\.late)?))(?:/([^/]+)(/.+)?)?"
)
_PACKAGED_UNITS = ("/usr/lib/systemd/system", "/lib/systemd/system")
_SERVICE_FOLDERS = {"State": "/var/lib/", "Cache": "/var/cache/", "Logs": "/var/log/"}
_FOLDER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.+-]*)*")


def _service_folders(lines: list[str]) -> dict[str, int]:
    """The folders a unit's lines give its service, and their mode. As systemd reads them: names
    add up over lines, an empty value clears them, and the last mode counts, 0755 unless set.
    None at all when something in them isn't read here (a quoted name, a specifier)."""
    names: dict[str, list[str]] = {kind: [] for kind in _SERVICE_FOLDERS}
    modes = dict.fromkeys(_SERVICE_FOLDERS, 0o755)
    for line in lines:
        key, _, value = line.partition("=")
        kind, _, what = key.partition("Directory")
        if key == "DynamicUser":
            if value.lower() not in ("no", "false", "off", "0", "n", "f"):
                return {}  # its folders are elsewhere, behind links
        elif kind in names and what == "Mode":
            mode = _octal(value)
            if mode is None:
                return {}
            modes[kind] = mode
        elif kind in names and not what:
            if not value:
                names[kind] = []
            for word in value.split():
                name = word.partition(":")[0]  # "name:link": the folder, then a link to it
                if not _FOLDER.fullmatch(name):
                    return {}
                names[kind].append(name)
    return {
        _SERVICE_FOLDERS[kind] + name: modes[kind]
        for kind, found in names.items()
        for name in found
    }


def _overridden(unit: str, snapshot: Any) -> bool:
    """Whether anything outside its package may set the unit differently: a unit of its name in
    another folder, or a drop-in for it, for another name of it or for every service. Unknown
    counts as yes. A unit masked (linked to /dev/null) isn't started, so it sets nothing."""
    section = snapshot.sections.get("systemd")
    if section is None or not section.complete:
        return True
    found = [
        (match[1], match[2], match[3], item)
        for where, item in section.items.items()
        if (match := _SYSTEM_UNITS.fullmatch(where)) and isinstance(item, dict)
    ]
    for folder, name, _, item in found:
        # A unit folder reached through a link: what is in it is listed under where that leads,
        # so it isn't found here. /lib is a link to /usr/lib on the RHEL family.
        leads = item.get("resolved") or folder
        merged = (folder, leads) == ("/lib/systemd/system", "/usr/lib/systemd/system")
        if name is None and (item.get("type") == "l" or leads != folder) and not merged:
            return True
    found = [entry for entry in found if entry[1] is not None]
    names = {unit}
    for _, name, below, item in found:  # links to it: "dbus-org.freedesktop.fwupd.service"
        if below is None and str(item.get("link_target") or "").rpartition("/")[2] == unit:
            names.add(name)
    prefixes = set()
    for name in names:
        parts = name.removesuffix(".service").split("-")
        prefixes |= {"-".join(parts[:n]) + "-.service.d" for n in range(1, len(parts))}
    template = unit.partition("@")[0] + "@" if "@" in unit else None  # its instances too
    for folder, name, below, item in found:
        if name.endswith(".d"):
            if below is None and item.get("type") == "d":
                continue  # the folder itself: what is in it counts; a link to one isn't followed
            if (
                name.removesuffix(".d") in names
                or name in prefixes
                or (template and name.startswith(template))
                or (name == "service.d" and folder not in _PACKAGED_UNITS)
            ):
                return True
        elif below is None and folder not in _PACKAGED_UNITS:
            if name == unit or (template and name.startswith(template)):
                own = {f"{packaged}/{unit}" for packaged in _PACKAGED_UNITS}
                if item.get("link_target") not in {"/dev/null", *own}:
                    return True
    return False


def opened_by_its_service(path: str, item: dict[str, Any], snapshot: Any) -> bool:
    """Whether a package's folder has the mode its own package's service gives it (John,
    2026-12-26): systemd sets a service's state, cache and log folders at each start, whatever
    the package ships (Alma 10's fwupd: /var/lib/fwupd is 0700 in the package, 0755 once its
    service has run). The unit is exactly its package's, by the digest in rpm's database, and
    nothing on the server overrides it. Only the mode differs, neither its group nor others may
    write there, and a group gains only what everyone does: the group's bits alone may be what an
    access list gives a named account."""
    if set(item.get("results") or [item.get("result")]) != {"mode"}:
        return False
    services = (snapshot.live or {}).get("package_services")
    if not isinstance(services, dict):
        return False
    try:
        now = int(str(item.get("mode")), 8)
        expected = int(str(item.get("expected_mode")), 8)
    except ValueError:
        return False
    if not (stat.S_ISDIR(now) and stat.S_ISDIR(expected)) or now & 0o7022:
        return False
    if (now & ~expected & 0o070) >> 3 & ~now:
        return False
    for where, service in services.items():
        unit = _SERVICE_UNIT.fullmatch(where)
        if (
            unit is not None
            and isinstance(service, dict)
            and service.get("package") == item.get("package")
            and _service_folders(service.get("lines") or []).get(path) == stat.S_IMODE(now)
            and not _overridden(unit[1], snapshot)
        ):
            return True
    return False
