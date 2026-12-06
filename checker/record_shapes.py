"""What the records the analysis keeps hold, as the collector sends them
(GHSA-96cr-658g-hm2c).

The stream's protocol checks each record's frame (module, name, data an
object) but not what is inside it: that is the collector's own business, and
a collector replaced by root on a broken-into server can send anything. The
builders and the checks read these fields as the collector writes them, so a
field of another type (an account's name as a number) could stop an analysis
or make a check fail. A record whose fields aren't as the collector sends
them is set aside, as a gap in what its module saw.

Only fields the analysis reads are listed; a field that is missing is left to
the code that reads it, which already allows for that.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

Check = Callable[[Any], bool]


def _text(value: Any) -> bool:
    return isinstance(value, str)


def _whole(value: Any) -> bool:
    return type(value) is int


def _number(value: Any) -> bool:
    return type(value) in (int, float)


def _flag(value: Any) -> bool:
    return isinstance(value, bool)


def _object(value: Any) -> bool:
    return isinstance(value, dict)


def _or_none(check: Check) -> Check:
    return lambda value: value is None or check(value)


def _list_of(check: Check) -> Check:
    return lambda value: isinstance(value, list) and all(check(v) for v in value)


def _address(value: Any) -> bool:
    """[host, port], as /proc/net gives them."""
    return (
        isinstance(value, list)
        and len(value) == 2
        and isinstance(value[0], str)
        and type(value[1]) is int
    )


TEXT, WHOLE, NUMBER, FLAG = _text, _whole, _number, _flag
OPT_TEXT, OPT_WHOLE, OPT_NUMBER = _or_none(_text), _or_none(_whole), _or_none(_number)
TEXTS, WHOLES = _list_of(_text), _list_of(_whole)

SHAPES: dict[tuple[str, str], dict[str, Check]] = {
    ("host_facts", "clock"): {
        "utc": OPT_TEXT,
        "tzname": _or_none(TEXTS),
        "localtime_link": OPT_TEXT,
    },
    ("accounts", "account"): {
        "name": TEXT,
        "uid": OPT_WHOLE,
        "gid": OPT_WHOLE,
        "home": OPT_TEXT,
        "shell": OPT_TEXT,
        "password": _or_none(_object),
        "line": OPT_WHOLE,
    },
    ("accounts", "group"): {
        "name": TEXT,
        "gid": OPT_WHOLE,
        "members": TEXTS,
        "line": OPT_WHOLE,
    },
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
    ("processes", "process"): {
        "pid": WHOLE,
        "ppid": OPT_WHOLE,
        "state": OPT_TEXT,
        "uids": _or_none(WHOLES),
        "gids": _or_none(WHOLES),
        "loginuid": OPT_WHOLE,
        "comm": OPT_TEXT,
        "exe": OPT_TEXT,
        "cmdline": OPT_TEXT,
        "cgroup": OPT_TEXT,
        "netns": OPT_TEXT,
        "start_time": OPT_TEXT,
        "cpu_seconds": OPT_NUMBER,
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
        "type": _or_none(lambda v: isinstance(v, str) or type(v) is int),  # unknown: its number
        "pid": OPT_WHOLE,
        "line": OPT_TEXT,
        "id": OPT_TEXT,
        "user": OPT_TEXT,
        "host": OPT_TEXT,
        "time": OPT_TEXT,
        "session": OPT_WHOLE,
        "address": OPT_TEXT,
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


def misshapen_meta(meta: dict[str, Any]) -> str | None:
    """The first of a source's facts that isn't as the collector sends it."""
    for field, check in SOURCE_META.items():
        if field in meta and not check(meta[field]):
            return field
    return None


def misshapen(module: str, name: str, data: dict[str, Any]) -> str | None:
    """The first field of a record that isn't as the collector sends it, or
    None (also for a record not listed here)."""
    shape = SHAPES.get((module, name))
    if shape is None:
        return None
    for field, check in shape.items():
        if field in data and not check(data[field]):
            return field
    return None
