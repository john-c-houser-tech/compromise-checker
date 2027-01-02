"""What the records the analysis keeps hold, as the collector sends them
(GHSA-96cr-658g-hm2c; guard and fix: John, 2026-12-05).

The stream's protocol checks each record's frame (module, name, data an
object) but not what is inside it: that is the collector's own business, and
a collector replaced by root on a broken-into server can send anything. The
builders and the checks read these fields as the collector writes them, so a
field of another type (an account's name as a number) could stop an analysis
or make a check fail. A record whose fields aren't as the collector sends
them is set aside, as a gap in what its module saw.

Listed: the fields the snapshot keeps for the checks or the events builder
reads, by record kind, and the file facts every record shares. A field that
is missing is left to the code that reads it, which already allows for that,
except the few in REQUIRED.
tests/collector checks that every record and source the collector writes
fits.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Any

Check = Callable[[Any], bool]

# The builders' guards turn a record they can't read into a gap. The tests
# and the fuzzer set STRICT, so a bug a record reaches fails loudly there
# instead; the tests also set STRICT_SHAPES, so a record of theirs set aside
# for its shape fails too (every fixture is then a shape check).
STRICT = False
STRICT_SHAPES = False
MAX_NOTES = 20  # set-aside notes kept for the report; past that, counted by module

# The collector's modules (its MODULES; tests/test_record_shapes.py keeps them
# in step): what's set aside past MAX_NOTES is counted under one of these, or
# "other", so names a forged stream makes up can't crowd a real module out.
COLLECTOR_MODULES = frozenset(
    "host_facts auth_log auth_journal accounts sudoers ssh pam cron systemd startup hooks"
    " system_journal boots login_records crash_dumps kernel_modules package_verify"
    " system_files unusual_files processes network logging_state software mail web_logs"
    " containers".split()
)


def _text(value: Any) -> bool:
    return isinstance(value, str)


def _whole(value: Any) -> bool:
    return type(value) is int


def _number(value: Any) -> bool:
    return type(value) in (int, float) and value == value and abs(value) != float("inf")


def _or_none(check: Check) -> Check:
    return lambda value: value is None or check(value)


def _list_of(check: Check) -> Check:
    return lambda value: isinstance(value, list) and all(check(v) for v in value)


def _dict_of(check: Check) -> Check:
    return lambda value: (
        isinstance(value, dict) and all(isinstance(k, str) and check(v) for k, v in value.items())
    )


def _shaped(shape: dict[str, Check]) -> Check:
    """An object whose listed fields, where present, are as listed."""
    return lambda value: (
        isinstance(value, dict)
        and all(field not in value or check(value[field]) for field, check in shape.items())
    )


def _address(value: Any) -> bool:
    """[host, port], as /proc/net gives them."""
    return (
        isinstance(value, list)
        and len(value) == 2
        and isinstance(value[0], str)
        and type(value[1]) is int
    )


def _moment(value: Any) -> bool:
    """An ISO 8601 time with its offset, as the collector writes times."""
    if not isinstance(value, str):
        return False
    try:
        return datetime.fromisoformat(value).tzinfo is not None
    except ValueError:
        return False


def _flag(value: Any) -> bool:
    return isinstance(value, bool)


def _text_or_whole(value: Any) -> bool:
    return isinstance(value, str) or type(value) is int


TEXT, WHOLE = _text, _whole
OPT_TEXT, OPT_WHOLE, OPT_NUMBER = _or_none(_text), _or_none(_whole), _or_none(_number)
OPT_MOMENT = _or_none(_moment)
TEXTS, WHOLES = _list_of(_text), _list_of(_whole)

# File facts (the collector's path_facts and walk entries), whatever record
# carries them. A socket's inode is text and a log file's times are numbers,
# so those are left to their kinds.
COMMON: dict[str, Check] = {
    "path": OPT_TEXT,
    "uid": OPT_WHOLE,
    "gid": OPT_WHOLE,
    "size": OPT_WHOLE,
    "nlink": OPT_WHOLE,
    "mode": OPT_TEXT,
    "sha256": OPT_TEXT,
    "name_flags": _or_none(TEXTS),
    "changed_after_modified_seconds": OPT_WHOLE,
}

_PROCESS: dict[str, Check] = {
    "pid": WHOLE,
    "ppid": OPT_WHOLE,
    "state": OPT_TEXT,
    "uids": _or_none(WHOLES),
    "gids": _or_none(WHOLES),
    "threads": OPT_WHOLE,
    "loginuid": OPT_WHOLE,
    "comm": OPT_TEXT,
    "exe": OPT_TEXT,
    "cwd": OPT_TEXT,
    "root": OPT_TEXT,
    "argc": OPT_WHOLE,
    "cmdline": OPT_TEXT,
    "cgroup": OPT_TEXT,
    "netns": OPT_TEXT,
    "start_time": OPT_MOMENT,
    "cpu_seconds": OPT_NUMBER,
    "loader_environment": _dict_of(OPT_TEXT),
    "suspicious_mappings": TEXTS,
    "fds": _dict_of(WHOLE),
    "std_streams": _dict_of(_shaped({"kind": OPT_TEXT, "inode": OPT_TEXT})),
    "open_files": _list_of(_shaped({"fd": OPT_TEXT, "target": OPT_TEXT})),
    # What is mounted on or in its /proc folder (0.3.12 on).
    "covered": _or_none(
        _shaped(
            {
                "mounts": OPT_WHOLE,
                "whole": _or_none(_flag),
                "point": OPT_TEXT,
                "root": OPT_TEXT,
                "fstype": OPT_TEXT,
            }
        )
    ),
}

_CHANGED_FILE: dict[str, Check] = {
    "package": OPT_TEXT,
    "result": TEXT,
    "access_list": _or_none(_flag),
}

SHAPES: dict[tuple[str, str], dict[str, Check]] = {
    ("host_facts", "clock"): {
        "utc": OPT_TEXT,
        "tzname": _or_none(TEXTS),
        "localtime_link": OPT_TEXT,
    },
    ("host_facts", "kernel_taint"): {"value": OPT_WHOLE},
    ("accounts", "account"): {
        "name": TEXT,
        "uid": OPT_WHOLE,
        "gid": OPT_WHOLE,
        "home": OPT_TEXT,
        "shell": OPT_TEXT,
        "password": _or_none(_shaped({"status": OPT_TEXT, "algorithm": OPT_TEXT})),
        "line": OPT_WHOLE,
    },
    ("accounts", "group"): {
        "name": TEXT,
        "gid": OPT_WHOLE,
        "members": TEXTS,
        "line": OPT_WHOLE,
    },
    ("systemd", "unit_folder"): {  # 0.3.14 on
        "path": TEXT,
        "variable": TEXT,
        "uid": OPT_WHOLE,
        "system": _flag,
    },
    ("systemd", "unit_folders_summary"): {
        "named": WHOLE,
        "complete": _flag,
        "unclear": TEXTS,
        "command": _shaped({"argv": TEXTS, "executable_sha256": OPT_TEXT, "problem": OPT_TEXT}),
        "running": _flag,
    },
    ("systemd", "file"): {
        "made_from": OPT_TEXT,
        "made_from_file": OPT_TEXT,
        "runtime_uid": OPT_WHOLE,
        "resolved": OPT_TEXT,
    },
    ("system_files", "start_program"): {  # 0.3.14 on
        "path": TEXT,
        "size": OPT_WHOLE,
        "sha256": OPT_TEXT,
        "settings": _flag,
        "packaged": _or_none(_flag),
    },
    ("system_files", "start_programs_summary"): {
        "looked": TEXTS,
        "mounted": TEXTS,
        "compared": _flag,
    },
    ("system_files", "start_programs_done"): {"complete": _flag},
    ("system_files", "dbus_services"): {"unowned": TEXTS, "complete": _flag},
    ("accounts", "password_status"): {
        "name": TEXT,
        "status": OPT_TEXT,
        "algorithm": OPT_TEXT,
        "line": OPT_WHOLE,
        "last_change_days": OPT_WHOLE,
        "last_change": OPT_TEXT,
        "min_days": OPT_WHOLE,
        "max_days": OPT_WHOLE,
        "warn_days": OPT_WHOLE,
        "inactive_days": OPT_WHOLE,
        "expire_days": OPT_WHOLE,
        "expire": OPT_TEXT,
    },
    ("kernel_modules", "kernel_module"): {
        "name": TEXT,
        "size": OPT_WHOLE,
        "refcount": OPT_WHOLE,
        "used_by": TEXTS,
        "state": OPT_TEXT,
        "taint": OPT_TEXT,
        "sys_taint": OPT_TEXT,
    },
    ("processes", "process"): _PROCESS,
    ("processes", "hidden_process"): _PROCESS,
    ("processes", "system_mount"): {  # 0.3.14 on
        "mounts": OPT_WHOLE,
        "own": _or_none(_flag),
        "loop": _or_none(_flag),
        "auto": _or_none(_flag),
        "other": _or_none(_flag),
        "point": TEXT,
        "root": OPT_TEXT,
        "fstype": OPT_TEXT,
    },
    ("processes", "socket"): {
        "protocol": TEXT,
        "netns": OPT_TEXT,
        "local": _or_none(_address),
        "remote": _or_none(_address),
        "state": OPT_TEXT,
        "uid": OPT_WHOLE,
        "inode": OPT_TEXT,
        "pids": WHOLES,
        "type": OPT_TEXT,
        "ethertype": OPT_TEXT,
        "interface": OPT_TEXT,
    },
    ("login_records", "login_record"): {
        "path": TEXT,
        "index": OPT_WHOLE,
        "type": _or_none(_text_or_whole),  # a type glibc doesn't name: its number
        "pid": OPT_WHOLE,
        "line": OPT_TEXT,
        "id": OPT_TEXT,
        "user": OPT_TEXT,
        "host": OPT_TEXT,
        "time": OPT_MOMENT,
        "session": OPT_WHOLE,
        "address": OPT_TEXT,
    },
    ("containers", "container"): {
        "id": TEXT,
        "name": OPT_TEXT,
        "image": OPT_TEXT,
        "runtime": OPT_TEXT,
        "mounts": _list_of(_shaped({"source": OPT_TEXT, "destination": OPT_TEXT})),
        "capabilities": _or_none(TEXTS),
        "devices": _or_none(TEXTS),
    },
    ("containers", "containers_summary"): {"not_inventoried": _or_none(TEXTS)},
    ("network", "addresses"): {
        "ipv4": TEXTS,
        "ipv6": _list_of(
            _shaped(
                {
                    "address": TEXT,
                    "prefix": OPT_WHOLE,
                    "scope": OPT_WHOLE,
                    "flags": OPT_WHOLE,
                    "interface": OPT_TEXT,
                }
            )
        ),
        "truncated": _flag,
    },
    ("network", "ip_vs"): {"lines": TEXTS, "truncated": _flag},
    ("network", "firewall_loaded"): {
        "nf_tables": _flag,
        "nft_compat": _or_none(_flag),
        "ip_tables": _or_none(_flag),
        "ip6_tables": _or_none(_flag),
    },
    ("network", "interface"): {
        "name": TEXT,
        "flags": OPT_WHOLE,
        "state": OPT_TEXT,
        "rx_bytes": OPT_WHOLE,
        "tx_bytes": OPT_WHOLE,
    },
    ("logging_state", "audit_records"): {"lines": TEXTS},
    ("logging_state", "log_file"): {"created": OPT_NUMBER, "ctime": OPT_NUMBER},
    ("logging_state", "mac_state"): {
        "selinux": OPT_TEXT,
        "apparmor": _or_none(_shaped({"profiles": _dict_of(OPT_TEXT)})),
    },
    ("mail", "mail_queue"): {"queues": _dict_of(WHOLE), "cut": _or_none(TEXTS)},
    ("web_logs", "web_accounts"): {"names": TEXTS},
    ("web_logs", "exec_record"): {
        "time": OPT_TEXT,
        "pid": OPT_WHOLE,
        "ppid": OPT_WHOLE,
        "uid": OPT_WHOLE,
        "euid": OPT_WHOLE,
        "auid": OPT_WHOLE,
        "session": OPT_WHOLE,
        "argc": OPT_WHOLE,
        "comm": OPT_TEXT,
        "exe": OPT_TEXT,
        "cwd": OPT_TEXT,
        "argv": OPT_TEXT,
        "argv_cut": _or_none(_flag),
        "success": OPT_TEXT,
    },
    ("unusual_files", "unusual_file"): {"kind": OPT_TEXT},
    ("unusual_files", "web_file"): {"kind": OPT_TEXT},
    ("package_verify", "package_file_changed"): _CHANGED_FILE,
    ("package_verify", "conffile_changed"): _CHANGED_FILE,
    ("software", "package"): {
        "name": OPT_TEXT,
        "version": OPT_TEXT,
        "arch": OPT_TEXT,
        "manager": OPT_TEXT,
        "installed": OPT_NUMBER,
        # pacman's (A.2): when it was built, how pacman validated it, why it was installed.
        "built": OPT_NUMBER,
        "validation": OPT_TEXT,
        "reason": OPT_NUMBER,
    },
    ("software", "pacman_repositories"): {
        "order": _list_of(_text),
        "more": OPT_WHOLE,
        "long_names": OPT_WHOLE,
        "sig_levels": _dict_of(_dict_of(_text)),
    },
    # Any module's walk: how many directories it didn't enter, and why.
    ("*", "walk_summary"): {
        "top": OPT_TEXT,
        "not_descended": _or_none(_dict_of(OPT_WHOLE)),
        "entered": OPT_WHOLE,
        "unseen": OPT_WHOLE,
        "unseen_mounts": OPT_WHOLE,
        "left_mounts": _or_none(TEXTS),
        "left_system_mounts": _or_none(TEXTS),
    },
}

# A file source's facts (source_start's meta), as the collector's path_facts
# gives them; the snapshot keeps them on the file's item.
SOURCE_META: dict[str, Check] = {
    "type": OPT_TEXT,
    "mode": OPT_TEXT,
    "uid": OPT_WHOLE,
    "gid": OPT_WHOLE,
    "size": OPT_WHOLE,
    "inode": OPT_WHOLE,
    "mtime": OPT_TEXT,
    "ctime": OPT_TEXT,
}


def _first_misfit(shape: dict[str, Check], data: dict[str, Any]) -> str | None:
    for field, check in shape.items():
        if field in data and not check(data[field]):
            return field
    return None


def misshapen_meta(meta: dict[str, Any]) -> str | None:
    """The first of a source's facts that isn't as the collector sends it."""
    return _first_misfit(SOURCE_META, meta)


# Fields the collector always sends with a kind, which the checks read
# without allowing for their absence.
REQUIRED: dict[tuple[str, str], tuple[str, ...]] = {
    ("package_verify", "package_file_changed"): ("result",),
    ("package_verify", "conffile_changed"): ("result",),
}

# Kinds whose fields are named by a file on the server (os-release's keys):
# the common file facts don't apply.
FREE_KEYS = frozenset({("host_facts", "os_release")})


def misshapen(module: str, name: str, data: dict[str, Any]) -> str | None:
    """The first field of a record that isn't as the collector sends it, or
    None. A kind's own rule for a field comes before the common one."""
    shape = SHAPES.get((module, name)) or SHAPES.get(("*", name)) or {}
    for field in REQUIRED.get((module, name), ()):
        if field not in data:
            return field
    if (module, name) in FREE_KEYS:
        return _first_misfit(shape, data)
    common = {f: c for f, c in COMMON.items() if f not in shape}
    return _first_misfit(shape, data) or _first_misfit(common, data)
