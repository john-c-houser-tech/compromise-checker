"""Normalized events from a bundle (DESIGN.md §6): one per log record that
a check could use, with its time on the host's clock and corrected to the
controller's, typed fields, and the (already masked) line it came from.

Events can always be regenerated from the bundle; the tool's own session
on the host is recognised and marked (`own_session`) rather than dropped."""

from __future__ import annotations

import bisect
import ipaddress
import json
import re
import shlex
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta, tzinfo
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from checker import record_shapes
from checker.protocol import Error, Manifest, Record, SourceEnd, SourceStart, Trailer
from checker.record_shapes import misshapen, misshapen_meta

# 3: clock_changed; 4: unit.starting/finished; 5: mail; 6: web; 7: useradd shell;
# 8: package history; 9: PHP's own error log, dates a clock can't hold; 10: syslog dates
# read in an assumed zone say so (zone_assumed); 11: one line two logs time either side of a
# second is one record (#256); 12: fail2ban's starts, stops, bans and unbans (fail2ban.*);
# 13: records and lines that can't be read are noted (record_problems), not the end of the parse,
# and records not as the collector sends them are set aside (GHSA-96cr-658g-hm2c); 14: a log
# line that can't be read is skipped alone, not its source, and long numbers and programs that
# aren't text are read (GHSA-6crw-9x4p-h2r5); 15: behind a router, the tool's own login is the
# one accepted login with its key in the session's window (first-check false alarms, step 2)
PARSER_VERSION = 15
MAX_EVENT_LINE = 2048  # characters of the source line kept on each event

_MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_SYSLOG = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) {1,2}(?P<day>\d{1,2}) (?P<time>\d\d:\d\d:\d\d) "
    r"(?P<host>\S+) (?P<prog>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?: ?(?P<msg>.*)$"
)
_RFC3339 = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)) "
    r"(?P<host>\S+) (?P<prog>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?: ?(?P<msg>.*)$"
)


def _whole(text: str) -> int | None:
    """A number a log line gives (a port, a pid, a uid), or None when it has
    more digits than any such number: Python refuses to read more than 4,300,
    and one line that can't be read mustn't cost its source (GHSA-6crw-9x4p-h2r5)."""
    if len(text) > 18:
        return None
    try:
        return int(text)
    except ValueError:  # a digit int() doesn't read (superscript two is a digit to isdigit)
        return None


def _program(program: Any) -> str:
    """A log line's program name, or "" when it isn't text: the journal gives
    a list for a field set twice or not UTF-8 (GHSA-6crw-9x4p-h2r5)."""
    return program if isinstance(program, str) else ""


@dataclass
class Event:
    time: str | None  # ISO 8601 on the host's clock (None: no usable time)
    corrected: str | None  # the same, corrected by the host's measured clock offset
    source: str  # module, and the file for a log ("auth_log:/var/log/secure")
    type: str
    fields: dict[str, Any] = field(default_factory=dict)
    program: str | None = None
    line: str = ""
    own_session: bool = False
    also_in: list[str] = field(default_factory=list)  # other sources that logged it too

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


# --- What a log message means ------------------------------------------------------


class _Fields(dict[str, str | None]):
    """A rule's groups, found without a pattern: what classify reads of a match."""

    def groupdict(self) -> dict[str, str | None]:
        return dict(self)


class _SudoCommand:
    r"""sudo's line for a command, found as the pattern
    `^\s*(?P<user>\S+) : (?:(?P<reason>[^;=]+?) ; )?(?P<details>(?>\S+=[^;]*; )*)`
    `COMMAND=(?P<command>.*)$` finds it. In that pattern, an item's `\S+` stepped
    back to each "=" of a long word and read on from each to the line's end: a
    square of the line (and, before the item was atomic, more). Here each item is
    read once, from its last "=" back: the first split of it the pattern took."""

    _user = re.compile(r"\s*(?P<user>\S+) : ")
    _reason = re.compile(r"(?P<reason>[^;=]+?) ; ")  # lazy, but each step looks at 3 characters

    def search(self, text: str) -> _Fields | None:
        user = self._user.match(text)
        if user is None:
            return None
        reason = self._reason.match(text, user.end())
        starts = [(reason.end(), reason["reason"])] if reason else []
        # The last line break but a final one: a command can only start after it.
        line_break = text.rfind("\n", 0, len(text) - 1)
        for start, why in starts + [(user.end(), None)]:
            ends = self._items(text, start)
            for end in reversed(ends):  # the most items first, as `*` gives them back
                command = self._command(text, end, line_break)
                if command is not None:
                    return _Fields(
                        user=user["user"], reason=why, details=text[start:end], command=command
                    )
        return None

    @staticmethod
    def _items(text: str, at: int) -> list[int]:
        """Where each run of `NAME=value; ` items from `at` could end, none first.
        An item's name is a word (no blanks) reaching an "=" in it; its value runs
        to the first ";" after that "=", which a blank must follow. Of a word's
        "="s the last that works is the split taken, and is kept (atomic)."""
        ends = [at]
        while True:
            word = at
            while word < len(text) and not text[word].isspace():
                word += 1  # the word's end: the item's \S+ stays inside it
            semicolon = text.find(";", word)  # the first ";" at or after the word's end
            end = None
            for i in range(
                word - 1, at, -1
            ):  # each "=" past the word's first character, last first
                if text[i] == ";":
                    semicolon = i  # the first ";" after any "=" before this one
                elif (
                    text[i] == "=" and semicolon >= 0 and text[semicolon + 1 : semicolon + 2] == " "
                ):
                    end = semicolon + 2
                    break
            if end is None:
                return ends
            ends.append(end)
            at = end

    @staticmethod
    def _command(text: str, at: int, line_break: int) -> str | None:
        """`COMMAND=(.*)$` at `at`: the rest of the line, a line break only at its end.
        `line_break` is the text's last line break but a final one, found once: looking
        at the rest from each item read a square of a line of them."""
        start = at + len("COMMAND=")
        if not text.startswith("COMMAND=", at) or line_break >= start:
            return None
        return text[start:].removesuffix("\n")


class _ToFirstClose:
    r"""`head`, a name of one character or more up to the first ")", then `tail` (which
    starts with that ")"), searched for as the one pattern
    `head(?P<comm>[^)]+)tail` finds it. That search read from each start of
    head to the next ")": many starts before one took time growing with the
    square of their number (GHSA-385g-frwq-wq4j). Here each ")" is found, and
    tail tried there, once; the match itself comes from the pattern, at the start
    found."""

    def __init__(self, head: str, tail: str) -> None:
        self.pattern = re.compile(head + r"(?P<comm>[^)]+)" + tail)
        self._head = re.compile(head)
        self._tail = re.compile(tail)

    def search(self, text: str) -> re.Match[str] | None:
        close, fits = -1, False
        for head in self._head.finditer(text):
            if close < head.end():  # the first ")" after this start, and whether tail fits
                close = text.find(")", head.end())
                if close < 0:
                    return None  # none after this start, so none after any later one
                fits = self._tail.match(text, close) is not None
            if fits and close > head.end():
                return self.pattern.match(text, head.start())
        return None


_RULES: list[tuple[str | None, re.Pattern[str] | _ToFirstClose | _SudoCommand, str]] = [
    # (program, pattern, event type); program None matches any.
    (
        "sshd",
        re.compile(
            r"^Accepted (?P<method>\S+) for (?P<user>.+?) from (?P<address>\S+) port (?P<port>\d+)"
            r"(?: ssh2)?(?:: (?P<key_type>\S+) (?P<fingerprint>\S+))?"
        ),
        "ssh.login.accepted",
    ),
    (
        "sshd",
        re.compile(
            r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*?) "
            r"from (?P<address>\S+) port (?P<port>\d+)"
        ),
        "ssh.login.failed",
    ),
    (
        "sshd",
        re.compile(r"^Invalid user (?P<user>.*?) from (?P<address>\S+)(?: port (?P<port>\d+))?"),
        "ssh.invalid_user",
    ),
    (
        "sshd",
        re.compile(
            r"^(?:error: )?maximum authentication attempts exceeded for (?P<invalid>invalid user )?"
            r"(?P<user>.*?) from (?P<address>\S+) port (?P<port>\d+)"
        ),
        "ssh.login.too_many_failures",
    ),
    (
        "sshd",
        re.compile(
            r"^(?:Connection closed by|Disconnected from) (?:authenticating|(?P<invalid>invalid)) "
            r"user (?P<user>.*?) (?P<address>\S+) port (?P<port>\d+)"
        ),
        "ssh.login.abandoned",
    ),
    (
        None,
        re.compile(
            r"^pam_unix\((?P<service>[^:]+):session\): session (?P<action>opened|closed) "
            r"for user (?P<user>[^\s(]+)(?:\(uid=\d+\))?(?: by (?P<by>[^\s(]+))?"
        ),
        "session",
    ),
    (
        None,
        re.compile(
            r"^(?P<module>pam_unix|pam_sss)\((?P<service>[^:]+):auth\): authentication failure;"
            r"(?P<rest>.*)$"
        ),
        "auth.failure",
    ),
    (
        # A refusal or failure puts its reason first ("3 incorrect password
        # attempts", "command not allowed", "user NOT in sudoers").
        "sudo",
        _SudoCommand(),
        "sudo.command",
    ),
    ("sudo", re.compile(r"^\s*(?P<user>\S+) : (?P<reason>user NOT in sudoers)"), "sudo.denied"),
    ("su", re.compile(r"^FAILED SU \(to (?P<target>\S+)\) (?P<user>\S+)"), "su.failed"),
    ("su", re.compile(r"^\(to (?P<target>\S+)\) (?P<user>\S+) on (?P<tty>\S+)"), "su.switch"),
    (
        "useradd",
        re.compile(
            r"^new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+)"
            r"(?:, GID=\d+)?(?:, home=[^,]*)?(?:, shell=(?P<shell>[^,]*))?"
            r"(?:, from=(?P<origin>\S+))?"
        ),
        "account.created",
    ),
    ("userdel", re.compile(r"^delete user '(?P<user>[^']+)'"), "account.deleted"),
    (
        "usermod",
        re.compile(r"^add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'"),
        "group.member_added",
    ),
    (
        "usermod",
        re.compile(r"^delete '(?P<user>[^']+)' from (?:shadow )?group '(?P<group>[^']+)'"),
        "group.member_removed",
    ),
    (
        "usermod",
        re.compile(r"^change user name '(?P<old_user>[^']+)' to '(?P<user>[^']+)'"),
        "account.renamed",
    ),
    ("usermod", re.compile(r"^(?P<action>lock|unlock) user '(?P<user>[^']+)'"), "account.lock"),
    ("usermod", re.compile(r"^change user '(?P<user>[^']+)'"), "account.modified"),
    (
        "gpasswd",
        re.compile(r"^user (?P<user>\S+) added by (?P<by>\S+) to group (?P<group>\S+)"),
        "group.member_added",
    ),
    (
        "gpasswd",
        re.compile(r"^user (?P<user>\S+) removed by (?P<by>\S+) from group (?P<group>\S+)"),
        "group.member_removed",
    ),
    (
        "gpasswd",
        re.compile(r"^members of group (?P<group>\S+) set by (?P<by>\S+) to (?P<members>.*)$"),
        "group.members_set",
    ),
    ("groupadd", re.compile(r"^new group: name=(?P<group>[^,]+)"), "group.created"),
    (None, re.compile(r"password changed for (?P<user>\S+)"), "account.password_changed"),
    (
        "systemd-logind",
        # systemd 256 and later quote both: New session '5' of user 'jch' with …
        re.compile(
            r"^New session '?(?P<session>[^\s']+?)'? of user '?(?P<user>[^\s']+?)'?\.?(?:\s|$)"
        ),
        "logind.session_new",
    ),
    (
        "systemd-logind",
        re.compile(
            r"^(?:Removed session '?(?P<session>[^\s'.]+)"
            r"|Session '?(?P<session2>[^\s'.]+)'? logged out)"
        ),
        "logind.session_end",
    ),
    (
        "systemd-logind",
        re.compile(
            r"^(?:System is (?P<what>rebooting|powering down)"
            r"|The system will (?P<what2>reboot|power off|halt|suspend) now"
            r"|Power key pressed)"
        ),
        "system.shutdown_requested",
    ),
    (
        "kernel",
        _ToFirstClose(r"Out of memory: Killed process (?P<pid>\d+) \(", r"\)"),
        "kernel.oom_kill",
    ),
    (
        "kernel",
        # Each starts only where a word does: searched from every position of
        # a long run, these took time growing with the square of its length
        # (GHSA-385g-frwq-wq4j).
        re.compile(r"(?<!\S)(?P<comm>\S+)\[(?P<pid>\d+)\]: segfault at"),
        "kernel.segfault",
    ),
    ("kernel", re.compile(r"(?:BUG: |Oops|general protection fault)"), "kernel.oops"),
    ("kernel", re.compile(r"blocked for more than \d+ seconds"), "kernel.hung_task"),
    ("kernel", re.compile(r"(?:mce: |Machine check)"), "kernel.machine_check"),
    (
        "kernel",
        re.compile(
            r"(?<![\w-])(?P<module>[\w-]+): "
            r"(?:module verification failed|loading out-of-tree module"
            r"|module license '[^']*' taints kernel)"
        ),
        "kernel.module_taint",
    ),
    (
        "systemd-coredump",
        _ToFirstClose(r"Process (?P<pid>\d+) \(", r"\) of user (?P<uid>\d+) dumped core"),
        "process.core_dump",
    ),
    (
        "systemd",
        re.compile(r"^(?P<unit>\S+\.(?:service|timer|socket|mount|scope)): Failed with result"),
        "unit.failed",
    ),
    ("systemd", re.compile(r"^Started (?P<what>.+?)\.?$"), "unit.started"),
    ("systemd", re.compile(r"^Stopped (?P<what>.+?)\.?$"), "unit.stopped"),
    ("systemd", re.compile(r"^Time has been changed$"), "system.clock_changed"),
    # Oneshot services (the automatic updaters) log Starting… and Finished…,
    # never Started.
    ("systemd", re.compile(r"^Starting (?P<what>.+?)(?:\.\.\.|…)$"), "unit.starting"),
    ("systemd", re.compile(r"^Finished (?P<what>.+?)\.?$"), "unit.finished"),
    (
        "systemd",
        re.compile(r"^Reached target (?P<target>(?:System )?(?:Shutdown|Reboot|Power-Off)\S*)"),
        "system.shutdown",
    ),
]
_SUDO_KEY = re.compile(r"(TTY|PWD|USER)=")


def _sudo_details(text: str) -> dict[str, str]:
    """TTY=, PWD= and USER= from a sudo line's details, as a search for
    `(TTY|PWD|USER)=([^;]*?) ;` over them finds them, in one pass: the value
    can't cross a `;`, so each match is the first key in a stretch between
    two that ends in a space. The search itself took time growing with the
    square of a stretch with many keys and no " ;" (GHSA-385g-frwq-wq4j)."""
    found = {}
    for stretch in text.split(";")[:-1]:  # each one followed by a ";"
        key = _SUDO_KEY.search(stretch)
        if key and stretch.endswith(" ") and key.end() < len(stretch):
            found[key[1]] = stretch[key.end() : -1]
    return found


def classify(program: str | None, message: str) -> tuple[str, dict[str, Any]] | None:
    """(event type, fields) for a log message a check can use, else None."""
    name = _program(program).rsplit("/", 1)[-1]
    for wanted, pattern, kind in _RULES:
        if wanted is not None and name != wanted and not name.startswith(wanted + "-"):
            continue
        match = pattern.search(message)
        if not match:
            continue
        fields = {k: v for k, v in match.groupdict().items() if v is not None}
        if "port" in fields:
            port = _whole(fields.pop("port"))
            if port is not None:
                fields["port"] = port
        if kind == "system.shutdown_requested" and "what2" in fields:
            fields["what"] = fields.pop("what2")
        if kind == "logind.session_end" and "session2" in fields:
            fields["session"] = fields.pop("session2")
        if kind == "account.lock":
            kind = "account.locked" if fields.pop("action") == "lock" else "account.unlocked"
        if kind == "sudo.command":
            reason = fields.get("reason", "")
            if reason:  # refused or failed: the command did not run
                failed = "incorrect password" in reason or "password is required" in reason
                kind = "sudo.failed" if failed else "sudo.denied"
            details = _sudo_details(fields.pop("details", "") + " ;")
            # sudo's USER= is who the command runs as, not who ran sudo.
            names = {"TTY": "tty", "PWD": "pwd", "USER": "runas"}
            fields.update({names[k]: v.strip() for k, v in details.items()})
        if kind in ("ssh.login.failed", "ssh.login.too_many_failures", "ssh.login.abandoned"):
            fields["invalid_user"] = bool(fields.pop("invalid", None))
        if kind == "session":
            kind = "session." + fields.pop("action")
        return kind, fields
    return None


# --- Mail (DESIGN.md §8.9) ---------------------------------------------------------------

# Postfix's daemons log as postfix/<daemon> (postfix-<instance>/<daemon>
# for a second instance). Every address arrives fingerprinted (h:…@domain).
_POSTFIX = re.compile(r"^postfix[\w.-]*/(?P<daemon>[\w-]+)$")
_POSTFIX_PICKUP = re.compile(r"^(?P<queue_id>\w+): uid=(?P<uid>\d+) from=<(?P<sender>[^>]*)>")
_POSTFIX_DELIVERY = re.compile(
    r"^(?P<queue_id>\w+): to=<(?P<recipient>[^>]*)>,(?: orig_to=<[^>]*>,)? "
    r"relay=(?P<relay>[^,\s]+),.*? status=(?P<status>sent|deferred|bounced|expired)\b"
)
# Postfix's agents that deliver into mailboxes on the host itself, and the
# relays that say so (Dovecot's LMTP socket, private/…).
_LOCAL_AGENTS = {"local", "virtual", "lmtp"}
_LOCAL_RELAYS = ("local", "virtual", "private/", "dovecot")
_DELIVERY_STATUS = {
    "sent": "mail.sent",
    "deferred": "mail.deferred",
    "bounced": "mail.bounced",
    "expired": "mail.bounced",
}
_EXIM = re.compile(
    r"^(?P<date>\d{4}-\d\d-\d\d) (?P<clock>\d\d:\d\d:\d\d)(?:\.\d+)?(?: (?P<zone>[+-]\d{4}))?"
    r"(?: \[(?P<pid>\d+)\])? (?P<queue_id>\S+) (?P<flag><=|=>|->|\*\*|==) (?P<address>\S+)"
    r"(?P<rest>.*)$"
)
_EXIM_FLAGS = {"=>": "mail.sent", "->": "mail.sent", "==": "mail.deferred", "**": "mail.bounced"}
_EXIM_HOST = re.compile(r" H=(\S+(?: \[[^\]]+\])?)")
_EXIM_FIELD = re.compile(r" (U|P|R|T)=(\S+)")


def _domain(address: str) -> str:
    return address.rpartition("@")[2].lower() if "@" in address else ""


def classify_mail(program: str | None, message: str) -> tuple[str, dict[str, Any]] | None:
    """(event type, fields) for a Postfix log message about outgoing mail:
    a local submission (pickup, with the submitting UID), and each
    delivery attempt sent, deferred or bounced."""
    daemon = _POSTFIX.match(_program(program))
    if daemon is None:
        return None
    if daemon["daemon"] == "pickup":
        found = _POSTFIX_PICKUP.search(message)
        if found:
            fields = found.groupdict()
            uid = _whole(fields.pop("uid"))
            if uid is not None:
                fields["uid"] = uid
            return "mail.submitted", fields
        return None
    found = _POSTFIX_DELIVERY.search(message)
    if found is None:
        return None
    fields = found.groupdict()
    status = fields.pop("status")
    fields["domain"] = _domain(fields["recipient"])
    if daemon["daemon"] in _LOCAL_AGENTS or fields["relay"].startswith(_LOCAL_RELAYS):
        fields["local"] = True  # delivered into a mailbox here: not outgoing
    return _DELIVERY_STATUS[status], fields


def classify_exim(line: str) -> tuple[str, dict[str, Any], dict[str, str]] | None:
    """(event type, fields, the line's date parts) for an Exim main log line
    about outgoing mail: a local submission (P=local, with the submitting
    user) and each delivery sent, deferred or bounced."""
    found = _EXIM.match(line)
    if found is None:
        return None
    rest = found["rest"]
    named = dict(_EXIM_FIELD.findall(rest))
    when = {k: found[k] for k in ("date", "clock", "zone") if found[k]}
    if found["flag"] == "<=":
        if not named.get("P", "").startswith("local") or "U" not in named:
            return None  # mail received from elsewhere, not submitted here
        fields = {"queue_id": found["queue_id"], "user": named["U"], "sender": found["address"]}
        return "mail.submitted", fields, when
    host = _EXIM_HOST.search(rest)
    fields = {
        "queue_id": found["queue_id"],
        "recipient": found["address"],
        "relay": host.group(1) if host else named.get("T", "local"),
        "domain": _domain(found["address"]),
    }
    if host is None and found["flag"] in ("=>", "->"):
        fields["local"] = True  # no remote host: a local delivery
    return _EXIM_FLAGS[found["flag"]], fields, when


# --- Times ---------------------------------------------------------------------------


def host_zone(localtime_link: str | None) -> tuple[tzinfo, bool]:
    """The host's zone from its /etc/localtime link (…/zoneinfo/Area/City);
    (UTC, True) when it can't be known — the bool says it was assumed."""
    if localtime_link and "zoneinfo/" in localtime_link:
        name = localtime_link.split("zoneinfo/", 1)[1]
        try:
            return ZoneInfo(name), False
        except (ZoneInfoNotFoundError, ValueError):
            pass
    return UTC, True


def resolve_syslog_years(
    parsed: list[tuple[int, int, str]], newest: datetime, zone: tzinfo
) -> list[tuple[datetime | None, bool]]:
    """Years for traditional syslog dates (no year), each with whether it is
    uncertain. Lines are in time order and the last is no later than the
    file's modification time (`newest`), so walking back from the end, the
    year steps back whenever the month goes up (December before January),
    and a last line dated after the file's time belongs to the year before.

    Only December before January is a sure year boundary: any other step
    back (a log quiet across New Year, or a clock that jumped, as on a VM
    that boots on a wrong date until NTP corrects it), a line dated after
    the one following it in the same month, and a last line more than 31
    days before the file's time mark the times from there back uncertain."""
    out: list[tuple[datetime | None, bool]] = [(None, True)] * len(parsed)
    local_newest = newest.astimezone(zone)
    year, later, uncertain = local_newest.year, None, False
    for i in range(len(parsed) - 1, -1, -1):
        month, day, clock = parsed[i]
        if later is None:
            if month > local_newest.month:
                year -= 1
                uncertain = month != 12 or local_newest.month != 1
        elif month > later[0]:
            year -= 1
            uncertain = uncertain or (month, later[0]) != (12, 1)
        elif (month, day, clock) > later:
            uncertain = True  # out of order within a month: the clock went back
        later = (month, day, clock)
        try:
            hour, minute, second = (int(x) for x in clock.split(":"))
            moment = datetime(year, month, day, hour, minute, second, tzinfo=zone)
        except ValueError:  # 29 February in the wrong year, a damaged line
            out[i] = (None, True)
            continue
        if i == len(parsed) - 1 and local_newest - moment > timedelta(days=31):
            uncertain = True
        out[i] = (moment, uncertain)
    return out


def _iso(moment: datetime | None) -> str | None:
    return moment.astimezone(UTC).isoformat() if moment is not None else None


# --- Building events from a bundle ------------------------------------------------------


class EventBuilder:
    """A bundle walk consumer (checker.bundle.Consumer) that produces
    events. `controller_started` is when the controller started the run
    (its clock), from which the host's clock offset is measured."""

    def __init__(self, controller_started: datetime | None = None) -> None:
        self.controller_started = controller_started
        self.events: list[Event] = []
        self.manifest_data: Manifest | None = None
        self.zone: tzinfo = UTC
        self.zone_assumed = True
        self.offset = timedelta(0)
        self.offset_known = False
        self.problems: list[str] = []
        self.problems_more = 0  # past the 20 listed (GHSA-96cr-658g-hm2c)
        self._set_aside: set[int] = set()  # sources not read (GHSA-96cr-658g-hm2c)
        # Each source's lines skipped as unreadable: how many, and the first one's error
        # (GHSA-6crw-9x4p-h2r5), noted when the source ends.
        self._unread: dict[int, tuple[int, str]] = {}
        # Per open auth_log source: the classified lines with traditional
        # syslog dates, waiting for the source's end to learn their years.
        self._syslog: dict[int, list[tuple[tuple[int, int, str], tuple]]] = {}
        # Whether the collector asked sudo for the account's rules (2.7b).
        self.sudo_lookup = False
        # A login log cut short loses its newest lines first: the tool's own
        # login among them (mark_own_session's key fallback stands down).
        self.logins_cut = False
        self.web = WebLogs()

    # Consumer interface
    def manifest(self, manifest: Manifest) -> None:
        self.manifest_data = manifest
        if self.controller_started is not None:
            # The collector's start on the host's clock against the
            # controller's: the difference is the host's clock offset (the
            # program starts within seconds of the session).
            self.offset = manifest.started_at - self.controller_started
            self.offset_known = True

    def record(self, record: Record) -> None:
        # Set aside when not as the collector sends it (the snapshot records
        # that gap), and a record that can't be read ends nothing: it is noted
        # and the rest is read (GHSA-96cr-658g-hm2c).
        if misshapen(record.module, record.name, record.data) is not None:
            return
        try:
            self._record(record)
        except Exception as exc:  # noqa: BLE001 - noted, the rest is read
            if record_shapes.STRICT:
                raise
            why = f"{record.name[:100]} record that couldn't be read ({type(exc).__name__})"
            self._problem(why)

    def _record(self, record: Record) -> None:
        if record.module == "host_facts" and record.name == "clock":
            self.zone, self.zone_assumed = host_zone(record.data.get("localtime_link"))
        elif record.module == "login_records" and record.name == "login_record":
            self._login_record(record.data)
        elif (record.module, record.name) == ("sudoers", "sudo_input_logging"):
            self.sudo_lookup = bool(record.data.get("lookup_command"))
        elif (record.module, record.name) == ("web_logs", "exec_record"):
            self._exec_record(record.data)
        elif (record.module, record.name) == ("software", "package_change"):
            self._package_change(record.data)
        elif (record.module, record.name) == ("network", "fail2ban_entry"):
            self._fail2ban_entry(record.data)

    def source_start(self, start: SourceStart) -> None:
        if misshapen_meta(start.meta or {}) is not None:
            self._set_aside.add(start.source_id)  # the snapshot records the gap
        elif _log_kind(start) is not None:
            self._syslog[start.source_id] = []

    def _problem(self, why: str) -> None:
        if why in self.problems:
            return
        if len(self.problems) < 20:
            self.problems.append(why)
        else:
            self.problems_more += 1

    def _source_failed(self, start: SourceStart, exc: Exception) -> None:
        if record_shapes.STRICT:
            raise exc
        self._syslog.pop(start.source_id, None)
        self._set_aside.add(start.source_id)
        why = f"{start.name[:200]}: couldn't be read ({type(exc).__name__})"
        self._problem(why)

    def line(self, start: SourceStart, line: bytes) -> None:
        # A line that can't be read is skipped and noted, not its source:
        # anyone can write a log line, and one mustn't cost the others
        # (GHSA-96cr-658g-hm2c, GHSA-6crw-9x4p-h2r5).
        if start.source_id in self._set_aside:
            return
        try:
            self._line(start, line)
        except Exception as exc:  # noqa: BLE001 - noted, the rest is read
            self._line_failed(start, exc)

    def _line_failed(self, start: SourceStart, exc: Exception) -> None:
        if record_shapes.STRICT:
            raise exc
        count, kind = self._unread.get(start.source_id, (0, type(exc).__name__))
        self._unread[start.source_id] = (count + 1, kind)

    def _line(self, start: SourceStart, line: bytes) -> None:
        text = line.decode("utf-8", "replace")
        if start.module == "web_logs" and start.kind == "file":
            if start.name.startswith("/var/log/"):
                self.web.line(self, start.name, text.rstrip("\n"))
            return
        kind = _log_kind(start)
        if kind == "exim":
            self._exim_line(start, text)
        elif kind is not None:
            self._log_line(start, text)
        elif start.module in ("auth_journal", "system_journal"):
            self._journal_line(start, text)
        elif start.module == "mail" and start.kind == "command":
            self._journal_line(start, text, "mail_journal", classify_mail)
        elif start.module == "boots":
            self._boot_line(start, text)

    def source_end(self, start: SourceStart, end: SourceEnd) -> None:
        if end.truncated and start.module in LOGIN_MODULES:
            self.logins_cut = True
        self.source_cut(start, cut=False)

    def source_cut(self, start: SourceStart, cut: bool = True) -> None:
        if cut and start.module in LOGIN_MODULES:
            self.logins_cut = True
        if start.source_id in self._syslog:
            try:
                self._flush_syslog(start, cut=cut)
            except Exception as exc:  # noqa: BLE001 - noted, the rest is read
                self._source_failed(start, exc)
        if unread := self._unread.pop(start.source_id, None):
            count, kind = unread
            lines = "a line" if count == 1 else f"{count} lines"
            self._problem(f"{start.name[:200]}: {lines} couldn't be read ({kind})")

    def error(self, error: Error) -> None:
        pass

    def trailer(self, trailer: Trailer) -> None:
        pass

    # Helpers
    def _add(self, moment, source, kind, fields, program=None, line=""):
        """Add one event. Classified fields are this event's own dict."""
        try:
            corrected = moment - self.offset if moment is not None and self.offset_known else moment
            when, fixed = _iso(moment), _iso(corrected)
        except OverflowError:  # a date a log line can write and a clock can't hold
            when, fixed = None, None
        self.events.append(
            Event(
                time=when,
                corrected=fixed,
                source=source,
                type=kind,
                fields=fields,
                program=program,
                line=line[:MAX_EVENT_LINE],
            )
        )

    def _log_line(self, start: SourceStart, text: str) -> None:
        source, rules = _log_source(start)
        match = _RFC3339.match(text)
        if match:
            try:
                moment = datetime.fromisoformat(match["ts"].replace("Z", "+00:00"))
            except ValueError:
                moment = None
            self._message(
                moment, source, match["prog"], match["msg"], match["pid"], text, rules=rules
            )
            return
        match = _SYSLOG.match(text)
        if match and match["mon"] in _MONTHS:
            # Classified now, so only lines that are events wait for their year.
            found = rules(match["prog"], match["msg"])
            if found is None:
                return
            key = (_MONTHS[match["mon"]], int(match["day"]), match["time"])
            pending = (match["prog"], match["pid"], found, text[:MAX_EVENT_LINE])
            self._syslog.setdefault(start.source_id, []).append((key, pending))

    def _flush_syslog(self, start: SourceStart, cut: bool = False) -> None:
        pending = self._syslog.pop(start.source_id, [])
        if not pending:
            return
        # A cut-off source has no later line than its last that arrived;
        # its modification time still bounds it.
        mtime = (start.meta or {}).get("mtime")
        try:
            newest = datetime.fromisoformat(mtime) if mtime else None
        except ValueError:
            newest = None
        if newest is None and self.manifest_data is not None:
            newest = self.manifest_data.started_at
        if newest is None:
            newest = datetime.now(UTC)
        years = resolve_syslog_years([key for key, _ in pending], newest, self.zone)
        source, _ = _log_source(start)
        for (moment, uncertain), (_, (program, pid, found, text)) in zip(
            years, pending, strict=True
        ):
            extra: dict[str, Any] = {"year_inferred": True}
            if uncertain:
                extra["time_uncertain"] = True
            if self.zone_assumed:
                # Its wall-clock date read in a zone the host didn't give (UTC assumed): its
                # moment may be hours off, so nothing may be judged by it (#281's review).
                extra["zone_assumed"] = True
            if cut:
                extra["source_cut"] = True
            try:  # one entry that can't be read costs only itself (GHSA-6crw-9x4p-h2r5)
                self._emit(moment, source, program, found, pid, text, extra)
            except Exception as exc:  # noqa: BLE001 - noted, the rest is kept
                self._line_failed(start, exc)

    def _exim_line(self, start: SourceStart, text: str) -> None:
        found = classify_exim(text.rstrip("\n"))
        if found is None:
            return
        kind, fields, when = found
        try:
            moment = datetime.fromisoformat(f"{when['date']}T{when['clock']}")
            if "zone" in when:
                moment = datetime.fromisoformat(
                    f"{when['date']}T{when['clock']}{when['zone'][:3]}:{when['zone'][3:]}"
                )
            else:  # Exim logs local time unless told otherwise
                moment = moment.replace(tzinfo=self.zone)
        except ValueError:
            moment = None
        self._add(moment, f"mail_log:{start.name}", kind, fields, "exim", text)

    def _message(self, moment, source, program, message, pid, text, extra=None, rules=None):
        found = (rules or classify)(program, message)
        if found is not None:
            self._emit(moment, source, program, found, pid, text, extra)

    def _emit(self, moment, source, program, found, pid, text, extra=None):
        kind, fields = found
        if pid and (number := _whole(pid)) is not None:
            fields.setdefault("pid", number)
        if extra:
            fields.update(extra)
        self._add(moment, source, kind, fields, program, text)

    def _journal_line(self, start: SourceStart, text: str, source=None, rules=None) -> None:
        try:
            entry = json.loads(text)
        except (ValueError, RecursionError):  # nested past what json reads (GHSA-fx89-rw83-qx2q)
            return
        if not isinstance(entry, dict):
            return
        message = entry.get("MESSAGE")
        if isinstance(message, list):  # bytes that weren't valid UTF-8
            message = bytes(b for b in message if isinstance(b, int) and 0 <= b < 256).decode(
                "utf-8", "replace"
            )
        if not isinstance(message, str):
            return
        stamp = entry.get("_SOURCE_REALTIME_TIMESTAMP") or entry.get("__REALTIME_TIMESTAMP")
        try:
            moment = datetime.fromtimestamp(int(stamp) / 1e6, UTC) if stamp else None
        except (ValueError, TypeError, OverflowError, OSError):  # a list: GHSA-6crw-9x4p-h2r5
            moment = None
        if entry.get("_TRANSPORT") == "kernel":
            program = "kernel"
        elif str(entry.get("_PID")) == "1":
            program = "systemd"
        else:
            program = (
                _program(entry.get("SYSLOG_IDENTIFIER")) or _program(entry.get("_COMM")) or None
            )
        extra = {}
        for key, name in (("_AUDIT_SESSION", "audit_session"), ("_BOOT_ID", "boot_id")):
            if isinstance(entry.get(key), str):
                extra[name] = entry[key]
        # Fields the journal itself sets ("trusted"): who really logged it,
        # whatever name the message gives itself.
        for key, name in (
            ("_SYSTEMD_UNIT", "systemd_unit"),
            ("_COMM", "journal_comm"),
            ("_UID", "journal_uid"),
        ):
            if isinstance(entry.get(key), str):
                extra[name] = entry[key]
        pid = entry.get("SYSLOG_PID") or entry.get("_PID")
        pid = pid if isinstance(pid, str) and pid.isdigit() else None
        self._message(moment, source or start.module, program, message, pid, message, extra, rules)

    def _exec_record(self, data: dict[str, Any]) -> None:
        try:
            moment = datetime.fromisoformat(data["time"]) if data.get("time") else None
        except ValueError:
            moment = None
        fields = {
            k: data[k]
            for k in ("pid", "ppid", "uid", "euid", "auid", "session", "comm", "exe", "cwd", "argv")
            if data.get(k) not in (None, "")
        }
        fields["success"] = data.get("success") == "yes"
        if data.get("argv_cut"):  # longer than the collector keeps: its end wasn't read
            fields["argv_cut"] = True
        self._add(
            moment,
            "web_logs:audit",
            "process.exec",
            fields,
            data.get("comm"),
            data.get("argv") or "",
        )

    _BOOT = re.compile(
        r"^\s*(?P<index>-?\d+)\s+(?P<boot_id>[0-9a-f]{32})\s+(?:\w{3}\s+)?"
        r"(?P<first>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?: \S+)?\s+(?:\w{3}\s+|—\s*)?"
        r"(?P<last>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)?"
    )

    def _boot_line(self, start: SourceStart, text: str) -> None:
        match = self._BOOT.match(text)
        if not match:
            return
        try:
            first = datetime.fromisoformat(match["first"]).replace(tzinfo=self.zone)
        except ValueError:
            first = None
        index = _whole(match["index"])
        if index is None:
            return
        fields = {"index": index, "boot_id": match["boot_id"]}
        if match["last"]:
            fields["last_entry"] = match["last"]
        self._add(first, "boots", "system.boot_journal", fields, None, text)

    _UTMP_EVENTS = {
        "user_process": "login.session",
        "dead_process": "login.ended",
        "boot_time": "system.boot",
        "login_process": "login.prompt",
    }

    _PACKAGE_ACTIONS = ("install", "upgrade", "downgrade", "reinstall", "remove", "purge")

    def _package_change(self, data: dict[str, Any]) -> None:
        """A package installed, upgraded or removed (dpkg's log, dnf's
        history): `package.<action>`. dpkg logs the host's local time, read
        in the host's zone (host_facts comes first)."""
        action = data.get("action")
        if action not in self._PACKAGE_ACTIONS or not data.get("name"):
            return
        ambiguous = False
        try:
            if data.get("time"):
                moment = datetime.fromisoformat(data["time"])
            elif data.get("local_time"):
                local = datetime.strptime(data["local_time"], "%Y-%m-%d %H:%M:%S")
                moment = local.replace(tzinfo=self.zone)
                # The hour the clocks go back happens twice: either is possible.
                ambiguous = (
                    moment.utcoffset() != local.replace(tzinfo=self.zone, fold=1).utcoffset()
                )
            else:
                moment = None
        except (ValueError, TypeError):
            moment = None
        fields = {
            k: str(data[k])[:200]
            for k in ("manager", "name", "arch", "version", "previous")
            if data.get(k) not in (None, "")
        }
        if self.zone_assumed and data.get("local_time"):
            fields["zone_assumed"] = True
        if data.get("local_time") and moment is not None and ambiguous:
            fields["time_uncertain"] = True
        self._add(moment, f"software:{data.get('source') or 'package history'}",
                  f"package.{action}", fields)  # fmt: skip

    _FAIL2BAN_ACTIONS = ("start", "stop", "ban", "restore_ban", "unban")

    def _fail2ban_entry(self, data: dict[str, Any]) -> None:
        """A start, stop, ban or unban from fail2ban's own log: `fail2ban.<action>`. The
        collector reads fail2ban's local time in the host's zone, as fail2ban wrote it, and
        sends it as UTC; no address comes with it. An action this doesn't know is kept as
        `fail2ban.unknown`, which net.config reads as it would a ban: never dropped."""
        action = data.get("action")
        kind = action if action in self._FAIL2BAN_ACTIONS else "unknown"
        try:
            moment = datetime.fromisoformat(data["time"]) if data.get("time") else None
        except (ValueError, TypeError):
            moment = None
        if moment is not None and moment.tzinfo is None:
            moment = None  # never a naive time: it would be read in the controller's zone
        fields: dict[str, Any] = {}
        if isinstance(data.get("jail"), str) and data["jail"]:
            fields["jail"] = data["jail"][:64]
        if isinstance(data.get("pid"), int) and not isinstance(data["pid"], bool):
            fields["pid"] = data["pid"]
        if data.get("time_uncertain"):
            fields["time_uncertain"] = True
        if kind == "unknown":
            fields["action"] = str(action)[:64]
        self._add(moment, f"network:{data.get('source') or 'fail2ban log'}",
                  f"fail2ban.{kind}", fields)  # fmt: skip

    def _login_record(self, data: dict[str, Any]) -> None:
        path = data.get("path") or ""
        failed = path.rsplit("/", 1)[-1].startswith("btmp")
        kind = "login.failed" if failed else self._UTMP_EVENTS.get(data.get("type"))
        if data.get("type") == "run_level" and data.get("user") == "shutdown":
            kind = "system.shutdown_record"
        if kind is None:
            return
        try:
            moment = datetime.fromisoformat(data["time"]) if data.get("time") else None
        except ValueError:
            moment = None
        fields = {
            k: data[k]
            for k in ("user", "line", "host", "address", "pid")
            if data.get(k) not in (None, "")
        }
        self._add(moment, f"login_records:{path}", kind, fields)


# --- Web server logs (DESIGN.md §8.12) ------------------------------------------------------

_WEB_COMBINED = re.compile(
    r'^(?P<client>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)(?: "(?P<referrer>(?:[^"\\]|\\.)*)" '
    r'"(?P<agent>(?:[^"\\]|\\.)*)")?'
)
_WEB_NGINX_ERROR = re.compile(
    r"^(?P<time>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(?P<level>\w+)\] [^:]*: (?P<message>.*)$"
)
_WEB_APACHE_ERROR = re.compile(
    r"^\[(?P<time>\w{3} \w{3} [ \d]\d \d\d:\d\d:\d\d(?:\.\d+)? \d{4})\] "
    r"\[(?:[\w-]+:)?(?P<level>\w+)\](?: \[pid [^\]]*\])?(?: \[client (?P<client>[^\]]+)\])? "
    r"(?P<message>.*)$"
)
_WEB_PHP_FPM = re.compile(
    r"^\[(?P<time>\d\d-\w{3}-\d{4} \d\d:\d\d:\d\d(?:\.\d+)?)\] (?P<level>\w+): (?P<message>.*)$"
)
# PHP's own error_log file (RHEL's PHP-FPM pools default to one), which
# names its time zone: PHP's messages, and what applications write there.
_WEB_PHP_ERROR = re.compile(
    r"^\[(?P<time>\d\d-\w{3}-\d{4} \d\d:\d\d:\d\d)(?: (?P<zone>[\w/+-]+))?\]"
    r" (?:PHP (?P<level>[A-Za-z ]+?):\s+)?(?P<message>.*)$"
)
# The rest of a PHP error: not lines in an unknown format.
_WEB_PHP_CONTINUATION = re.compile(
    r"^(?:Stack trace:|#\d+ |\s+thrown in |PHP\s+(?:Stack trace:|\d+\. ))"
)
_WEB_ERROR_CLIENT = re.compile(r"client: ([^,\s]+)")
_WEB_ERROR_REQUEST = re.compile(r'request: "([^"]*)"')
# Paths a check looks at even when answered 2xx: scripts, and files a site
# should never serve (secrets, repositories, backups).
WEB_SCRIPT_PATH = re.compile(
    r"\.(?:php\d?|phtml|phar|cgi|pl|py|jsp|jspx|aspx?|sh)(?:$|[/?;])", re.I
)
WEB_SENSITIVE_PATH = re.compile(
    r"/\.(?:env|git|svn|hg|htpasswd|aws|ssh|docker)(?:$|[/?.])"
    r"|\.(?:bak|old|orig|swp|sql|tar|tgz|gz|zip|7z)$|~$",
    re.I,
)
# The attacks the collector names in masked values, matched here on what it
# leaves visible: the path, and the user agent (Log4Shell, Shellshock).
WEB_PATH_ATTACKS = (
    ("traversal", re.compile(r"\.\.[/\\]|[/\\]\.\.(?:[/\\]|$)|%2e%2e(?:%2f|%5c|/)", re.I)),
    ("php_code", re.compile(r"<\?(?:php|=)", re.I)),
    ("jndi", re.compile(r"\$\{\s*(?:jndi|lower|upper|env|sys)\s*:", re.I)),
    # Its blanks one run each: as `\s*:?\s*;?\s*` they could trade characters, and a long
    # run of blanks took time growing with its cube (GHSA-385g-frwq-wq4j).
    ("shellshock", re.compile(r"\(\s*\)\s*\{\s*(?::\s*)?(?:;\s*)?\}\s*;")),
    ("nul", re.compile(r"%00|\x00")),
)
WEB_ATTACK_NAMES = frozenset(
    ["jndi", "nul", "php_code", "php_wrapper", "shell", "shellshock", "sql", "traversal"]
)  # the collector's WEB_EXPLOITS
_WEB_MARKER = re.compile(r"\[MASKED:exploit:(\w+)\]")
WEB_NETWORKS = 2000  # source networks counted per bundle


def _client_address(text: str) -> str:
    """A client as logged, without a port ("1.2.3.4:5678",
    "[2001:db8::1]:5678", or Apache's "2001:db8::1:5678")."""
    text = text.strip()
    if text.startswith("[") and "]" in text:
        return text[1 : text.index("]")]
    try:
        ipaddress.ip_address(text.split("%")[0])
        return text
    except ValueError:
        pass
    host, _, port = text.rpartition(":")
    return host if port.isdigit() and host else text


def _network(address: str) -> str:
    try:
        ip = ipaddress.ip_address(_client_address(address).split("%")[0])
    except ValueError:
        return "unknown"
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    prefix = 24 if ip.version == 4 else 48
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


class WebLogs:
    """Web server log lines as events: every error-log line; access-log
    lines answered 5xx, carrying an attack marker, or for a script. The
    rest are counted per source network and status class
    (`requests`), and lines in no known format per file (`unparsed`)."""

    def __init__(self) -> None:
        self.requests: dict[str, dict[str, int]] = {}
        self.lines: dict[str, int] = {}
        self.unparsed: dict[str, int] = {}

    def line(self, builder: EventBuilder, name: str, text: str) -> None:
        self.lines[name] = self.lines.get(name, 0) + 1
        source = f"web_logs:{name}"
        found = _WEB_COMBINED.match(text)
        if found:
            self._request(builder, source, found, text)
            return
        for pattern, form in (
            (_WEB_NGINX_ERROR, "%Y/%m/%d %H:%M:%S"),
            (_WEB_APACHE_ERROR, "%a %b %d %H:%M:%S.%f %Y"),
            (_WEB_PHP_FPM, "%d-%b-%Y %H:%M:%S"),
            (_WEB_PHP_ERROR, "%d-%b-%Y %H:%M:%S"),
        ):
            found = pattern.match(text)
            if found:
                self._error(builder, source, found, form, text)
                return
        if not _WEB_PHP_CONTINUATION.match(text):
            self.unparsed[name] = self.unparsed.get(name, 0) + 1

    def _request(self, builder: EventBuilder, source: str, found, text: str) -> None:
        method, _, rest = found["request"].partition(" ")
        target = rest.rsplit(" ", 1)[0] if " " in rest else rest
        status = int(found["status"])
        # Markers count only where the collector puts them: the request and
        # the referrer (a user agent could carry a fake one).
        marked = _WEB_MARKER.findall(found["request"] + " " + (found["referrer"] or ""))
        # A host can write a marker into its own log, and the name reaches a finding's title.
        attacks = {name if name in WEB_ATTACK_NAMES else "unrecognised" for name in marked}
        path = target.split("?", 1)[0]
        agent = found["agent"] or ""
        agent_attacks = set()
        for name, pattern in WEB_PATH_ATTACKS:
            if pattern.search(path):
                attacks.add(name)
            elif name != "traversal" and pattern.search(agent):
                agent_attacks.add(name)
        network = _network(found["client"])
        keep = (
            status >= 500
            or attacks
            or agent_attacks
            or WEB_SCRIPT_PATH.search(target)
            or (status < 300 and WEB_SENSITIVE_PATH.search(path))
        )
        if not keep:
            if network in self.requests or len(self.requests) < WEB_NETWORKS:
                counts = self.requests.setdefault(network, {})
                kind = f"{status // 100}xx"
                counts[kind] = counts.get(kind, 0) + 1
            return
        try:
            moment = datetime.strptime(found["time"], "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            moment = None
        fields: dict[str, Any] = {
            "client": found["client"],
            "network": network,
            "method": method,
            "path": target,
            "status": status,
        }
        if (size := _whole(found["size"])) is not None:  # "-" when none was sent
            fields["size"] = size
        if found["referrer"] not in (None, "-", ""):
            fields["referrer"] = found["referrer"]
        if found["agent"]:
            fields["agent"] = found["agent"]
        if attacks:
            fields["attacks"] = sorted(attacks)
        if agent_attacks - attacks:
            # In the user agent only: the request itself didn't carry it.
            fields["agent_attacks"] = sorted(agent_attacks - attacks)
        builder._add(moment, source, "web.request", fields, None, text)

    def _error(self, builder: EventBuilder, source: str, found, form: str, text: str) -> None:
        stamp = found["time"]
        if "%f" in form and "." not in stamp:
            form = form.replace(".%f", "")
        elif "%f" not in form and "." in stamp:
            stamp = stamp.split(".", 1)[0]
        try:
            zone = builder.zone
            named = found.groupdict().get("zone")
            if named:
                try:
                    zone = ZoneInfo(named)
                except (ValueError, OSError, ZoneInfoNotFoundError):
                    pass  # a name it doesn't know: the host's, as for other logs
            moment = datetime.strptime(" ".join(stamp.split()), form).replace(tzinfo=zone)
        except ValueError:
            moment = None
        message = found["message"]
        level = (found["level"] or "notice").lower()
        fields: dict[str, Any] = {"level": level, "message": message[:500]}
        client = found.groupdict().get("client") or None
        if client is None:
            match = _WEB_ERROR_CLIENT.search(message)
            client = match.group(1) if match else None
        if client:
            fields["client"] = _client_address(client)
            fields["network"] = _network(fields["client"])
        request = _WEB_ERROR_REQUEST.search(message)
        if request:
            fields["request"] = request.group(1)
        builder._add(moment, source, "web.error", fields, None, text)

    def summary(self) -> dict[str, Any]:
        return {
            "requests_by_network": self.requests,
            "networks_cut": len(self.requests) >= WEB_NETWORKS,
            "lines": self.lines,
            "unparsed": self.unparsed,
        }


def _log_kind(start: SourceStart) -> str | None:
    """Which kind of log file a source is: "syslog" (the authentication
    logs, and syslog's or Postfix's mail logs), "exim" (Exim's main log),
    or None (not a log file read for events)."""
    if start.module == "auth_log":
        return "syslog"
    if start.module == "mail" and start.kind == "file" and start.name.startswith("/var/log/"):
        return "exim" if start.name.startswith("/var/log/exim") else "syslog"
    return None


def _log_source(start: SourceStart):
    """An event's source name for a log file, and the rules for its lines."""
    if start.module == "mail":
        return f"mail_log:{start.name}", classify_mail
    return f"auth_log:{start.name}", classify


# --- One record logged to several places -------------------------------------------------

# Fields only one kind of source carries, or that describe how an event was
# read rather than what was logged: left out when comparing.
_SOURCE_ONLY = {
    "audit_session",
    "boot_id",
    "systemd_unit",
    "journal_comm",
    "journal_uid",
    "year_inferred",
    "time_uncertain",
    "zone_assumed",
    "source_cut",
}


# How far apart two logs may time one line (#256): the journal stamps it when the program
# sent it, rsyslog when it got it, so the same line can fall either side of a second.
DUPLICATE_NEAR = timedelta(seconds=2)


def merge_duplicates(events: list[Event]) -> list[Event]:
    """The same record often reaches a bundle twice or three times: sshd and
    sudo lines in both /var/log/secure (or auth.log) and the journal, logind
    lines in both journal reads, mail lines in syslog's mail log and the journal. Records
    alike in type, process and fields (leaving out what only one kind of log carries), from
    different sources, timed within DUPLICATE_NEAR of each other, are one record, each paired
    with at most one of another source's (#256: not "alike to the second", which split a line
    the two logs timed either side of one). A journal read's record is kept, for its trusted
    fields, and the others are named in `also_in`; a record no kept one pairs with is kept too
    (the journal rate-limited one away). Pairing per source keeps real repeats."""
    buckets: dict[tuple, list[tuple[datetime, Event]]] = {}
    alone: list[Event] = []
    for event in events:
        moment = _moment_of(event.time)
        if moment is None:
            alone.append(event)
            continue
        fields = {k: v for k, v in event.fields.items() if k not in _SOURCE_ONLY}
        key = (event.type, json.dumps(fields, sort_keys=True, default=str))
        buckets.setdefault(key, []).append((moment, event))
    kept = alone
    for entries in buckets.values():
        by_source: dict[str, list[tuple[datetime, Event]]] = {}
        for moment, event in entries:
            by_source.setdefault(event.source, []).append((moment, event))
        if len(by_source) == 1:
            kept.extend(event for _, event in entries)
            continue
        # The kept source: a journal read first, for its trusted fields (the system journal
        # before the auth one, as before), then a log file. Not by count: a record no kept one
        # pairs with stays anyway (#286's reviews: a file's longer history mustn't decide it).
        order = sorted(
            by_source,
            key=lambda src: (src.startswith(("auth_log:", "mail_log:")), _Descending(src)),
        )
        # The kept records in time order, each with the sources whose record it stands for.
        pool: list[tuple[datetime, Event, set[str]]] = [
            (moment, event, set()) for moment, event in sorted(by_source[order[0]], key=_first)
        ]
        for source in order[1:]:
            times = [at for at, _, _ in pool]
            unpaired = []
            start = 0  # every kept record before it is paired with this source, or too early
            for moment, event in sorted(by_source[source], key=_first):
                index = max(start, bisect.bisect_left(times, moment - DUPLICATE_NEAR))
                while index < len(pool) and source in pool[index][2]:
                    index += 1
                if index < len(pool) and times[index] <= moment + DUPLICATE_NEAR:
                    # The earliest free one in the window: on two lists in time order, the
                    # most pairs (the nearest can take the one a later record needs).
                    pool[index][2].add(source)
                    start = index + 1
                else:
                    unpaired.append((moment, event, set()))  # no kept record is this one
            pool = sorted(pool + unpaired, key=lambda entry: entry[0])
        for _, event, paired in pool:
            event.also_in = sorted(paired)
            kept.append(event)
    return kept


class _Descending(str):
    """A source name that sorts the other way (system_journal before auth_journal)."""

    def __lt__(self, other: str) -> bool:
        return str.__gt__(self, other)


def _first(entry: tuple[datetime, Event]) -> datetime:
    return entry[0]


def _moment_of(text: str | None) -> datetime | None:
    try:
        moment = datetime.fromisoformat(text) if text else None
    except ValueError:
        return None
    if moment is not None and moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment


# --- The tool's own session ---------------------------------------------------------------

SELF_WINDOW = timedelta(minutes=5)
# The modules whose sources log SSH logins.
LOGIN_MODULES = ("auth_log", "auth_journal")
# Behind a router, how far a login taken by its key may be from the
# connection itself: from the session's start to its first data.
KEY_SLACK = timedelta(seconds=30)
# How soon after its own SSH login a systemd user manager it started logs.
_USER_MANAGER_DELAY = timedelta(seconds=30)


def _collector_command(session: dict[str, Any]) -> tuple[str, str] | None:
    """(python's file name, the arguments after it) of the collector's
    command, as sudo logs it: the command resolved to a full path, then the
    arguments joined by spaces."""
    command = session.get("command")
    if not command:
        return None
    argv = shlex.split(command)
    if "--" in argv:
        argv = argv[argv.index("--") + 1 :]
    if len(argv) < 2:
        return None
    return argv[0].rsplit("/", 1)[-1], " ".join(argv[1:])


def _is_collector(logged: str, expected: tuple[str, str] | None) -> bool:
    if expected is None:  # a session stored before commands were recorded
        program, _, args = logged.partition(" ")
        return program.rsplit("/", 1)[-1].startswith("python") and (
            args == "-I -B -" or args.startswith('-I -B -c import sys;sys.stderr.write("[checker-')
        )
    name, args = expected
    head, sep, tail = logged.partition(" ")
    return bool(sep) and tail == args and head.rsplit("/", 1)[-1] == name


def _public(address: str | None) -> bool:
    try:
        return address is not None and ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def mark_own_session(
    events: list[Event],
    session: dict[str, Any] | None,
    sudo_lookup: bool = False,
    logins_cut: bool = False,
) -> int:
    """Mark the events the tool's own connection caused, each tied to that
    connection rather than to its account or time alone:

    - its SSH login: the session's user, from its source port (and address,
      when the controller's own is public, so no NAT can change it), with
      the key that logged in; when no login has that port (a router changed
      it), the one sshd process accepting exactly that key, from a key file
      (not an agent), within seconds of the connection, unless a login log
      was cut short;
    - the PAM session (and any login record) of that sshd process;
    - the logind session whose number is the audit session the journal
      itself gave that PAM session — never a number read from a message —
      and its session scope's start and stop;
    - its sudo of exactly the collector's command (in that audit session,
      when the journal says), and that sudo process's PAM session; and the
      collector's own listing of the account's sudo rules;
    - a systemd user manager for the user starting within seconds of it.

    Returns how many were marked."""
    if not session:
        return 0
    user = session.get("user")
    try:
        started = datetime.fromisoformat(str(session.get("started_at")))
        ended = datetime.fromisoformat(str(session.get("ended_at") or session.get("started_at")))
    except ValueError:
        return 0
    if started.tzinfo is None:
        started = started.replace(tzinfo=UTC)
    if ended.tzinfo is None:
        ended = ended.replace(tzinfo=UTC)
    low, high = started - SELF_WINDOW, ended + SELF_WINDOW
    port = session.get("local_port")
    address = session.get("local_address") if _public(session.get("local_address")) else None
    used_key = session.get("client_key_fingerprint")
    offered = set(session.get("offered_key_fingerprints") or []) | {used_key}
    offered.discard(None)
    expected = _collector_command(session)

    def moment(event: Event) -> datetime | None:
        if event.corrected is None:
            return None
        found = datetime.fromisoformat(event.corrected)
        return found if low <= found <= high else None

    candidates = [e for e in events if moment(e) is not None]
    marked = 0

    def mark(event: Event) -> None:
        nonlocal marked
        if not event.own_session:
            event.own_session = True
            marked += 1

    # 1. The SSH login itself, and the sshd process that logged it.
    def ours(event: Event, by_port: bool) -> bool:
        f = event.fields
        if event.type not in ("ssh.login.accepted", "ssh.login.failed") or f.get("user") != user:
            return False
        if by_port and (port is None or f.get("port") != port):
            return False
        if address is not None and f.get("address") != address:
            return False
        keys = {used_key} if event.type == "ssh.login.accepted" else offered
        return f.get("fingerprint") is None or f["fingerprint"] in keys

    found = [e for e in candidates if ours(e, by_port=True)]
    connected = started
    try:
        connected = datetime.fromisoformat(str(session.get("first_data_at") or started))
    except ValueError:
        pass
    if connected.tzinfo is None:
        connected = connected.replace(tzinfo=UTC)
    if not found and used_key and session.get("auth") == "key" and not logins_cut:
        # Behind a router the server sees another source port. Then the one
        # accepted login for the account, between the connection's start
        # and its first data, with the very key this machine used (sshd logs
        # its fingerprint), from a key file only this machine holds (not an
        # agent's, the administrator's own), and in sshd's own lines. Not
        # when a failed login had the port (the router didn't change it), or
        # a login log was cut short (its newest lines, the tool's own login
        # among them, are what's lost). Two sshd processes, and none is
        # taken (plan first-check-false-alarms, decision 2).
        near = (started - KEY_SLACK, connected + KEY_SLACK)
        by_key = [
            e
            for e in candidates
            if e.type == "ssh.login.accepted"
            and e.fields.get("fingerprint") == used_key
            and e.fields.get("journal_comm", "sshd") in ("sshd", "sshd-session")
            and near[0] <= moment(e) <= near[1]
            and ours(e, by_port=False)
        ]
        processes = {e.fields.get("pid") if isinstance(e.fields.get("pid"), int) else id(e)
                     for e in by_key}  # fmt: skip
        if len(processes) == 1:
            found = by_key
    sshd_pids: set[int] = set()
    logins: list[datetime] = []
    for event in found:
        f = event.fields
        mark(event)
        if isinstance(f.get("pid"), int):
            sshd_pids.add(f["pid"])
        if event.type == "ssh.login.accepted":
            logins.append(moment(event))

    # 2. That process's PAM session and login records; the audit session the
    # journal gave them.
    audit_sessions: set[str] = set()
    for event in candidates:
        f = event.fields
        if f.get("pid") not in sshd_pids:
            continue
        if (event.type in ("session.opened", "session.closed") and f.get("service") == "sshd") or (
            event.type in ("login.session", "login.ended") and f.get("user") == user
        ):
            mark(event)
            if f.get("audit_session") not in (None, "4294967295"):
                audit_sessions.add(f["audit_session"])

    # 3. logind's session of that number (from logind itself, when the
    # journal says who logged it), and its scope.
    scopes = {f"session-{n}.scope" for n in audit_sessions} | {
        f"Session {n} of User {user}" for n in audit_sessions
    }
    for event in candidates:
        f = event.fields
        if event.type in ("logind.session_new", "logind.session_end"):
            if str(f.get("session")) not in audit_sessions:
                continue
            if event.type == "logind.session_new" and f.get("user") != user:
                continue
            trusted = f.get("journal_comm"), f.get("journal_uid")
            if "journal_comm" in f and trusted != ("systemd-logind", "0"):
                continue
            mark(event)
        elif event.type in ("unit.started", "unit.stopped") and f.get("what") in scopes:
            mark(event)

    # 4. Its sudo of the collector, and that sudo process's PAM session.
    sudo_pids: set[int] = set()
    for event in candidates:
        f = event.fields
        if event.type != "sudo.command" or f.get("user") != user:
            continue
        if f.get("runas", "root") != "root" or f.get("tty", "unknown") != "unknown":
            continue
        if not _is_collector(f.get("command") or "", expected):
            continue
        if "audit_session" in f and f["audit_session"] not in audit_sessions:
            continue
        mark(event)
        if isinstance(f.get("pid"), int):
            sudo_pids.add(f["pid"])
    for event in candidates:
        f = event.fields
        if (
            event.type in ("session.opened", "session.closed")
            and f.get("service") == "sudo"
            and f.get("pid") in sudo_pids
        ):
            mark(event)

    # 4b. The collector's own `sudo -ll -U <account>` (plan 2.7b), only when
    # the bundle says it ran one: root's `list` (sudo logs no more than
    # that), after the collector's own sudo, from that audit session when
    # the journal says; one at most, so another listing nearby stays.
    if sudo_lookup and sudo_pids:
        started_sudo = min(
            (moment(e) for e in candidates if e.type == "sudo.command" and e.own_session),
            default=None,
        )
        for event in candidates:
            f = event.fields
            if event.type != "sudo.command" or event.own_session or f.get("user") != "root":
                continue
            if (f.get("command") or "").split() != ["list"]:
                continue
            if f.get("runas", "root") != "root" or f.get("tty", "unknown") != "unknown":
                continue
            if "audit_session" in f and f["audit_session"] not in audit_sessions:
                continue
            if started_sudo is None or moment(event) < started_sudo:
                continue
            mark(event)
            break

    # 5. The user manager systemd starts for a first login.
    for event in candidates:
        f = event.fields
        if (
            event.type == "session.opened"
            and f.get("service") == "systemd-user"
            and f.get("user") == user
            and any(timedelta(0) <= moment(event) - at <= _USER_MANAGER_DELAY for at in logins)
        ):
            mark(event)
    return marked
