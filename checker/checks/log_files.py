"""Whether a log in two collections' /var/log listings is one file: for logs.cleared, and
net.config's fail2ban log."""

from __future__ import annotations

from typing import Any


def same_file(old: dict[str, Any], current: dict[str, Any]) -> bool:
    """Whether an entry of this collection's listing, at any name, is the file an earlier
    collection listed as `old`. The inode number alone doesn't say: a filesystem gives a
    deleted file's number to the next one made. Two creation times that differ are two files
    (the collector sends none on an overlay filesystem, where one file's can change). Where the
    earlier collection didn't read it (an older version's), a file created after the old one's
    last change, which that collection did read, is another. With no creation time now, the
    number decides."""
    if current.get("inode") != old.get("inode"):
        return False
    now, then, changed = current.get("created"), old.get("created"), old.get("ctime")
    if now is None:
        return True
    if then is not None:
        return now == then
    return changed is None or now <= changed


def holds(old: dict[str, Any], current: dict[str, Any]) -> bool:
    """Whether an entry is the file `old` was, with nothing cut from it: no smaller."""
    return same_file(old, current) and (current.get("size") or 0) >= (old.get("size") or 0)
