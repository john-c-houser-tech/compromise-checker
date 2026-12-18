"""What a pacman package declares about its files' modes and owners beyond its file list (the
Arch and Omarchy plan, A.6), so package.changed doesn't report what the package itself set.

Arch's packages list their files as root's, 0755 or 0644, and set the rest after installing:
systemd-tmpfiles' rules (`z /var/log/journal 2755 root systemd-journal`), which systemd applies
at boot and pacman's hook after each install, and Postfix's own table, /etc/postfix/postfix-files
(`$command_directory/postdrop:f:root:$setgid_group:2755`), which `postfix set-permissions` applies.
nginx hands its temporary folders to its worker account itself when it starts.

The collector sends a declaration file only when it is exactly its package's, by the SHA-256 in
pacman's database on the server: the same trust the mode and owner it explains already have,
since both come from that database (checking package files off the server, against the signed
packages, is a later step of the plan). A declaration counts only from a package installed from
a repository, never one built on the machine (family.local_build), and never explains a regular
file gaining set-user-ID, or set-group-ID unless Postfix's own table declares it."""

from __future__ import annotations

import re
import stat
from dataclasses import dataclass
from typing import Any

from checker import family

TMPFILES = re.compile(r"^/usr/lib/tmpfiles\.d/[^/]+\.conf$")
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


def tmpfiles(lines: list[str]) -> dict[str, list[Declared]]:
    found: dict[str, list[Declared]] = {}
    for line in lines:
        fields = line.split()
        if len(fields) < 3 or fields[0][0] not in _TYPES:
            continue
        kind, where = fields[0][0], fields[1]
        # Only a plain path: no specifiers (%m), globs, or quoting.
        if not where.startswith("/") or any(c in where for c in '%*?["\\'):
            continue
        mode_field = fields[2] if len(fields) > 2 else "-"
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
        found.setdefault(where.rstrip("/") or "/", []).append(
            Declared(mode, user, group, below=kind == "Z")
        )
    return found


def postfix_files(lines: list[str]) -> dict[str, list[Declared]]:
    found: dict[str, list[Declared]] = {}
    for line in lines:
        fields = line.split(":")
        if len(fields) < 5:
            continue
        name, _, owner, group, mode_field = fields[:5]
        head, sep, tail = name.partition("/")
        if head not in _POSTFIX:
            continue
        where = _POSTFIX[head] + (sep + tail if sep else "")
        if any(c in where for c in "$*?["):
            continue
        mode = None if mode_field == "-" else _octal(mode_field)
        user = None if owner == "-" else _POSTFIX_ACCOUNTS.get(owner, owner)
        grp = None if group == "-" else _POSTFIX_ACCOUNTS.get(group, group)
        if any(a is not None and a.startswith("$") for a in (user, grp)):
            continue
        found.setdefault(where, []).append(Declared(mode, user, grp, setgid=True))
    return found


def declarations(snapshot: Any) -> dict[str, list[Declared]]:
    """Every path a repository's package declares, from the snapshot's declaration files."""
    files = (snapshot.live or {}).get("declared_states")
    if not isinstance(files, dict):
        return {}
    signed = _from_repositories(snapshot)
    found: dict[str, list[Declared]] = {}
    for where, entry in files.items():
        if not isinstance(entry, dict) or entry.get("package") not in signed:
            continue
        lines = [line for line in entry.get("lines") or [] if isinstance(line, str)]
        if TMPFILES.match(where):
            parsed = tmpfiles(lines)
        elif where == POSTFIX_FILES and entry.get("package") == "postfix":
            parsed = postfix_files(lines)
        else:
            continue
        for path, declared in parsed.items():
            found.setdefault(path, []).extend(declared)
    return found


def _from_repositories(snapshot: Any) -> set[str]:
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
            names.add(item.get("name") or key.split()[0])
    return names


def _applying(found: dict[str, list[Declared]], path: str) -> list[Declared]:
    here = list(found.get(path, []))
    parent = path
    while "/" in parent.strip("/"):
        parent = parent.rsplit("/", 1)[0]
        here += [d for d in found.get(parent, []) if d.below]
    return here


def explained(path: str, item: dict[str, Any], found: dict[str, list[Declared]]) -> bool:
    """Whether every difference of this package file is its package's own declared state: its
    mode, owner and group now are what a declaration says, and nothing else differs."""
    results = set(item.get("results") or [item.get("result")])
    if not results or results - {"mode", "owner", "group"}:
        return False
    if item.get("package") == "nginx" and _NGINX_TEMP.match(path) and "mode" not in results:
        owner, group = item.get("owner"), item.get("group")
        return ("owner" not in results or owner in _WEB_ACCOUNTS) and (
            "group" not in results or group in _WEB_ACCOUNTS
        )
    declared = _applying(found, path)
    if not declared:
        return False
    if "mode" in results and not _mode_declared(item, declared):
        return False
    if "owner" in results and not any(
        d.user is not None and d.user in (item.get("owner"), str(item.get("uid"))) for d in declared
    ):
        return False
    return "group" not in results or any(
        d.group is not None and d.group in (item.get("group"), str(item.get("gid")))
        for d in declared
    )


def _mode_declared(item: dict[str, Any], declared: list[Declared]) -> bool:
    try:
        now, expected = int(str(item.get("mode")), 8), int(str(item.get("expected_mode")), 8)
    except ValueError:
        return False
    if stat.S_IFMT(now) != stat.S_IFMT(expected):
        return False  # its type changed: never a declared mode
    bits, regular = stat.S_IMODE(now), stat.S_ISREG(now)
    gained = bits & ~stat.S_IMODE(expected)
    for d in declared:
        if d.mode is None or d.mode != bits:
            continue
        if regular and gained & stat.S_ISUID:
            continue  # set-user-ID on a program: never explained
        if regular and gained & stat.S_ISGID and not d.setgid:
            continue
        return True
    return False
