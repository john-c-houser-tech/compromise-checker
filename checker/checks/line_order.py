"""Lines that were there at the baseline and are in another order now: in sudoers the last rule
that applies wins, in sshd's configuration the first value, and PAM takes a service's lines in
turn. A line added or removed is the other findings'; here only those in both are compared, and
only two that can affect each other count."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from typing import Any

from checker.snapshot import PAM_SPACE, Snapshot

# Lines compared with one another, from the first that moved to the last. Of more, it's said that
# they weren't compared.
MAX_COMPARED = 400


class TooMany(Exception):
    """More lines moved than are compared."""


def _files(snapshot: Snapshot | None, module: str) -> dict[str, list]:
    return ((snapshot.live.get("line_order") or {}).get(module) or {}) if snapshot else {}


def both(before: Snapshot | None, now: Snapshot, module: str) -> list[tuple[str, list, list]]:
    """(file, its lines at the baseline, its lines now) for each file in both."""
    then = _files(before, module)
    return [
        (path, then[path], lines)
        for path, lines in sorted(_files(now, module).items()) if path in then
    ]  # fmt: skip


def turned(
    before: list, now: list, read: Callable[[Any], Any], affect: Callable[[Any, Any], bool]
) -> Iterator[tuple[Any, Any]]:
    """Each two lines that are in both, that stand the other way round now, and that `affect` each
    other, by what `read` makes of each: the one that is first now, then the other."""
    shared = set(before) & set(now)
    old, new = [x for x in before if x in shared], [x for x in now if x in shared]
    while old and new and old[-1] == new[-1]:
        old.pop()
        new.pop()
    start = next((i for i, (a, b) in enumerate(zip(old, new, strict=False)) if a != b), None)
    if start is None:
        return
    old, new = old[start:], new[start:]
    if max(len(old), len(new)) > MAX_COMPARED:
        raise TooMany
    place = {line: i for i, line in enumerate(old)}
    said = {line: read(line) for line in new}  # once each: a line can be long
    for i, first in enumerate(new):
        for second in new[i + 1 :]:
            if place.get(second, -1) < place.get(first, -1) and affect(said[first], said[second]):
                yield first, second


def _once(lines: Any) -> list:
    return list(dict.fromkeys(lines))


# --- sudoers


def sudoers_moved(before: list[str], now: list[str]) -> list[str]:
    """The rules and defaults that win now over ones that won over them: the last that applies
    counts. What an include brings has its place among both; an alias can be anywhere."""
    old, new = (_once(lines[::-1])[::-1] for lines in (before, now))
    return _once(second for _, second in turned(old, new, _sudo_line, _sudo_affect))


_SUDO_ACCOUNT = re.compile(r"[a-z_][a-z0-9_.-]*\$?")
# account, host = (run as) TAGS: commands
_SUDO_RULE = re.compile(r"^(\S+)\s+([^=\s]+)\s*=\s*(\([^()]*\))?\s*((?:[A-Z_]+:\s*)*)([^=:()!\\]*)")


def _sudo_include(line: str) -> bool:
    word = line.split(None, 1)[0]
    return word[:1] in "#@" and word[1:] in ("include", "includedir")


# Whom a Defaults line is for, right after the word: users, hosts, commands or who is run as.
_SUDO_NAME = r'!*\s*(?:"[^"]*"|(?:\\.|[^\s,"\\])+)'
_SUDO_DEFAULTS = re.compile(rf"^Defaults(?:[:@>!]\s*{_SUDO_NAME}(?:\s*,\s*{_SUDO_NAME})*)?")


def _sudo_settings(line: str) -> frozenset[str] | None:
    """The names of the settings a Defaults line has. None if it can't be told whom it's for."""
    bound = _SUDO_DEFAULTS.match(line)
    rest = line[bound.end() :] if bound else ""
    if rest[:1].strip():
        return None
    parts = re.sub(r'"[^"]*"?', "", rest).split(",")
    names = {re.split(r"[\s=+-]", p.strip().lstrip("! \t"), maxsplit=1)[0] for p in parts}
    return frozenset(names - {""})


def _sudo_line(line: str) -> tuple[str, Any, Any]:
    """What kind of line it is, and what _sudo_affect goes by."""
    who, _, rest = line.partition(" ") if " " in line else line.partition("\t")
    if "_Alias" in line.split(None, 1)[0]:
        return "alias", None, None
    if _sudo_include(line):
        return "include", None, None
    if line.startswith("Defaults"):
        return "defaults", _sudo_settings(line), None
    one = _SUDO_ACCOUNT.fullmatch(who) and not rest.lstrip().startswith(",")
    rule = _SUDO_RULE.fullmatch(line)
    said = tuple("".join((rule[n] or "").split()) for n in (1, 2, 3, 4)) if rule else None
    return "rule", who if one else None, said


def _sudo_affect(one: tuple, other: tuple) -> bool:
    kinds = {one[0], other[0]}
    if "alias" in kinds:
        return False
    if "include" in kinds:
        return True
    if "defaults" in kinds:
        if len(kinds) > 1:
            return False
        return one[1] is None or other[1] is None or not one[1].isdisjoint(other[1])
    if one[1] and other[1] and one[1] != other[1]:
        return False  # two accounts
    # The same but for the commands: whichever applies, it says the same.
    return one[2] is None or one[2] != other[2]


# --- PAM


def pam_moved(path: str, before: list[str], now: list[str]) -> list[str]:
    """PAM takes the lines of one kind (auth, account, password, session) in turn; an @include has
    its place in all of them. In /etc/pam.conf each line names its service first. Where one line
    is there more or fewer times than before, its turn changed too: nothing else says so."""

    def kind(line: str) -> tuple[str, ...] | None:
        words = [w.lower() for w in PAM_SPACE.split(line)]
        if words[0] == "@include":
            return None
        if path == "/etc/pam.conf" and len(words) > 1:
            return words[0], words[1].lstrip("-")
        return (words[0].lstrip("-"),)

    def each(lines: list[str]) -> list[tuple[str, int]]:
        """Each line, with how often it was there already: two alike have their own turns."""
        times: Counter[str] = Counter()
        found = []
        for line in lines:
            found.append((line, times[line]))
            times[line] += 1
        return found

    def affect(one: Any, other: Any) -> bool:
        return None in (one, other) or one == other

    old, new = Counter(before), Counter(now)
    again = [line for line in _once(now) if line in old and old[line] != new[line]]
    moved = turned(each(before), each(now), lambda line: kind(line[0]), affect)
    return _once([*again, *(first[0] for first, _ in moved)])


# --- sshd

# sshd adds these up, or keeps one list of them, whatever their order.
ANY_ORDER = frozenset((
    "acceptenv", "allowgroups", "allowusers", "denygroups", "denyusers", "hostcertificate",
    "hostkey", "hostdsakey", "listenaddress", "port",
))  # fmt: skip
# Other names sshd takes for a setting.
SAME_SETTING = {
    "challengeresponseauthentication": "kbdinteractiveauthentication",
    "skeyauthentication": "kbdinteractiveauthentication",
    "dsaauthentication": "pubkeyauthentication",
    "pubkeyacceptedkeytypes": "pubkeyacceptedalgorithms",
    "hostbasedacceptedkeytypes": "hostbasedacceptedalgorithms",
    "keepalive": "tcpkeepalive",
}


def _everything(line: tuple[str, str, str]) -> bool:
    """A line whose place counts for every setting: what an Include brings comes there, and after
    `Match all` a setting wins over those before."""
    return line[1] == "include" or (line[1] == "match" and line[2].lower() == "all")


def _setting(line: tuple[str, str, str]) -> tuple[str, str]:
    key, value = SAME_SETTING.get(line[1], line[1]), line[2]
    if key == "subsystem":
        name, _, value = value.partition(" ")
        return f"subsystem {name}", value
    return key, value


def _sshd_affect(one: tuple[str, str, str], other: tuple[str, str, str]) -> bool:
    if one[1] in ANY_ORDER or other[1] in ANY_ORDER:
        return False
    whole = _everything(one), _everything(other)
    if all(whole):
        return True
    if any(whole):
        marker, setting = (one, other) if whole[0] else (other, one)
        return marker[1] == "include" or setting[1] != "match"
    (key, value), (other_key, other_value) = _setting(one), _setting(other)
    return key == other_key and key != "match" and value != other_value


def sshd_moved(before: list[list[str]], now: list[list[str]]) -> dict[str, list[Any]]:
    """The settings whose first value may be another now: {keyword: [(block, keyword, value)]},
    or what was moved past them (an Include, a `Match all`)."""
    old, new = (_once(tuple(line) for line in lines) for lines in (before, now))
    found: dict[str, list[Any]] = defaultdict(list)
    for first, second in turned(old, new, tuple, _sshd_affect):
        whole = [line for line in (first, second) if _everything(line)]
        named = [line for line in (first, second) if not _everything(line) and line[1] != "match"]
        keyword = _setting(named[0])[0].split(" ")[0] if named else "include"
        found[keyword] += whole[:1] or [first]
    return {keyword: _once(lines) for keyword, lines in sorted(found.items())}
