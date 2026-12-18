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
systemd-tmpfiles uses the first line for a path, so only that one counts."""

from __future__ import annotations

import re
import stat
from dataclasses import dataclass
from typing import Any

from checker import family

TMPFILES = re.compile(r"/usr/lib/tmpfiles\.d/[^/]+\.conf")
POSTFIX_FILES = "/etc/postfix/postfix-files"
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
    package: str
    mode: int | None  # permission bits (07777); None: not set
    user: str | None
    group: str | None
    below: bool = False  # tmpfiles' Z: everything under the path too
    setgid: bool = False  # may give a regular file set-group-ID (Postfix's table only)


def _octal(text: str) -> int | None:
    text = text.lstrip(":")
    return int(text, 8) if re.fullmatch(r"[0-7]{3,4}", text) else None


def _account(text: str) -> str | None:
    text = text.lstrip(":")
    return None if text in ("", "-") else text


def _plain(where: str) -> bool:
    """An absolute path as pacman lists it: no specifiers, globs, quoting, or . and .. parts."""
    if not where.startswith("/") or any(c in where for c in '%*?["\\$'):
        return False
    parts = where.strip("/").split("/")
    return all(part not in ("", ".", "..") for part in parts)


def tmpfiles(lines: list[str], package: str) -> list[tuple[str, Declared]]:
    found = []
    for line in lines:
        fields = line.split()
        if len(fields) < 3 or fields[0][0] not in _TYPES:
            continue
        kind, where = fields[0][0], fields[1].rstrip("/")
        if not _plain(where):
            continue
        if kind == "Z" and where.count("/") < 3:
            continue  # Z /usr, Z /var/lib: too far for anything to be explained by it
        mode_field = fields[2]
        if mode_field.startswith("~"):
            mode = None  # a mask on what is there: not one mode
        else:
            mode = None if mode_field == "-" else _octal(mode_field)
            if mode is None and mode_field != "-":
                continue  # not a mode tmpfiles takes
        user = _account(fields[3]) if len(fields) > 3 else None
        group = _account(fields[4]) if len(fields) > 4 else None
        if mode is None and user is None and group is None:
            continue
        found.append((where, Declared(package, mode, user, group, below=kind == "Z")))
    return found


def postfix_files(lines: list[str], package: str) -> list[tuple[str, Declared]]:
    found = []
    for line in lines:
        fields = line.split(":")
        if len(fields) < 5:
            continue
        name, _, owner, group, mode_field = fields[:5]
        head, sep, tail = name.partition("/")
        if head not in _POSTFIX:
            continue
        where = _POSTFIX[head] + (sep + tail if sep else "")
        if not _plain(where):
            continue
        mode = None if mode_field == "-" else _octal(mode_field)
        user = None if owner == "-" else _POSTFIX_ACCOUNTS.get(owner, owner)
        grp = None if group == "-" else _POSTFIX_ACCOUNTS.get(group, group)
        if any(a is not None and a.startswith("$") for a in (user, grp)):
            continue
        found.append((where, Declared(package, mode, user, grp, setgid=True)))
    return found


def declarations(snapshot: Any) -> dict[str, Declared]:
    """The declaration in force for each path, from repositories' packages: systemd-tmpfiles
    reads its files in the order of their names and uses the first line for a path."""
    files = (snapshot.live or {}).get("declared_states")
    if not isinstance(files, dict):
        return {}
    signed = repository_packages(snapshot)
    found: dict[str, Declared] = {}
    for where in sorted(files, key=lambda w: (w == POSTFIX_FILES, w.rsplit("/", 1)[-1], w)):
        entry = files[where]
        package = entry.get("package") if isinstance(entry, dict) else None
        if not isinstance(package, str) or package not in signed:
            continue
        lines = [line for line in entry.get("lines") or [] if isinstance(line, str)]
        if isinstance(where, str) and TMPFILES.fullmatch(where):
            parsed = tmpfiles(lines, package)
        elif where == POSTFIX_FILES and package == "postfix":
            parsed = postfix_files(lines, package)
        else:
            continue
        for path, declared in parsed:
            found.setdefault(path, declared)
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


def _applying(found: dict[str, Declared], path: str, package: str) -> list[Declared]:
    here = [found[path]] if path in found else []
    parent = path
    while parent.count("/") > 1:
        parent = parent.rsplit("/", 1)[0]
        if parent in found and found[parent].below:
            here.append(found[parent])
    return [d for d in here if d.package == package]


def explained(
    path: str, item: dict[str, Any], found: dict[str, Declared], snapshot: Any, signed: set[str]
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
    if package in _NGINX and _NGINX_TEMP.fullmatch(path) and "mode" not in results:
        return uid in _web_ids(snapshot, "accounts") and gid in _web_ids(snapshot, "groups")
    for d in _applying(found, path, package):
        if ("mode" in results and d.mode is None) or ("owner" in results and d.user is None):
            continue
        if "group" in results and d.group is None:
            continue
        if d.mode is not None and d.mode != bits:
            continue
        if d.user is not None and _id(snapshot, "accounts", d.user) != uid:
            continue
        if d.group is not None and _id(snapshot, "groups", d.group) != gid:
            continue
        gained = bits & ~stat.S_IMODE(expected) if "mode" in results else 0
        if kind == stat.S_IFREG and gained & stat.S_ISUID:
            continue  # set-user-ID on a program: never explained
        if kind == stat.S_IFREG and gained & stat.S_ISGID and not (d.setgid and d.group):
            continue
        return True
    return False


_NGINX = {"nginx", "nginx-mainline"}


def _web_ids(snapshot: Any, section: str) -> set[int]:
    return {i for n in _WEB_ACCOUNTS if (i := _id(snapshot, section, n)) is not None} | {0}
