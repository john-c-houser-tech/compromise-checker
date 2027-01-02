"""Anti-forensics (DESIGN.md §8.10, ★ all): logs cleared or truncated,
logging and audit stopped or reconfigured, shell history switched off,
SELinux and AppArmor turned down, security agents stopped, the clock set.

Intruders cover their tracks; covering them leaves tracks of its own."""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from checker import package_log
from checker.checks import COMPROMISE, Context, Finding, check, parse_time
from checker.checks.log_files import holds, same_file
from checker.events import Event

# Logs whose shrinking or vanishing matters most (by name, anywhere under
# /var/log): login records and the authentication, system and audit logs.
KEY_LOGS = re.compile(
    r"/(?:wtmp|btmp|lastlog|auth\.log|secure|syslog|messages|kern\.log|audit\.log)$"
)
ROTATED = re.compile(r"(?:\.\d+|-\d{8}|\.\d+\.gz|-\d{8}\.gz|\.old)$")
LOGGING_UNITS = re.compile(
    r"(?:auditd|Security Auditing|rsyslog|System Logging|systemd-journald|Journal Service"
    r"|syslog-ng)",
    re.IGNORECASE,
)
NEAR_SHUTDOWN = timedelta(minutes=15)
_AUDIT_OFF = re.compile(r"\baudit_enabled=0\b")
_OP_SET = re.compile(r"\bop=set\b")
_ENABLED_OFF = re.compile(r"\benabled=0\b")


def audit_disabled(line: str) -> bool:
    r"""Whether a CONFIG_CHANGE record switches auditing off, as
    `\baudit_enabled=0\b|\bop=set\b.*\benabled=0\b` found: that pattern read the
    rest of the line from each op=set, a square of a line of them
    (GHSA-385g-frwq-wq4j). Here each stretch between line breaks (which `.*`
    doesn't cross) is read from its first op=set, once."""
    if _AUDIT_OFF.search(line):
        return True
    at = 0
    while op := _OP_SET.search(line, at):
        end = line.find("\n", op.end())
        if _ENABLED_OFF.search(line, op.end(), len(line) if end < 0 else end):
            return True
        if end < 0:
            return False
        at = end + 1
    return False


REMOVE_RULE = re.compile(r"\bop=remove_rule\b")
ADD_RULE = re.compile(r"^type=CONFIG_CHANGE\b.*\bop=add_rule\b")
RESTART = timedelta(minutes=2)
RELOAD = timedelta(seconds=30)
# A MAC_STATUS record turning enforcement off: as `\btype=MAC_STATUS\b.*\benforcing=0\b`
# found it, whose search took time growing with the square of a line repeating
# its start, and an execve record carries the arguments anyone ran
# (GHSA-385g-frwq-wq4j). The same in linear time: on each line, the first
# type=MAC_STATUS leaves the most room for enforcing=0 after it.
_MAC_STATUS = re.compile(r"\btype=MAC_STATUS\b")
_ENFORCING_0 = re.compile(r"\benforcing=0\b")


def enforcing_off(line: str) -> bool:
    looked = -1  # the end of the last line looked at
    for status in _MAC_STATUS.finditer(line):
        if status.start() < looked:
            continue
        looked = line.find("\n", status.end())
        looked = len(line) if looked < 0 else looked
        if _ENFORCING_0.search(line, status.end(), looked):
            return True
    return False


AUDIT_DAEMON_END = re.compile(r"^type=DAEMON_(?:END|ABORT)\b")
_AUDIT_TIME = re.compile(r"msg=audit\((\d+)\.\d+:\d+\)")
# Time synchronisation, including hypervisors' (Hyper-V, VMware, KVM).
NTP_DAEMONS = {
    "chronyd",
    "systemd-timesyncd",
    "ntpd",
    "openntpd",
    "timesyncd",
    "vmtoolsd",
    "hv_kvp_daemon",
    "qemu-ga",
    "phc2sys",
    "ptp4l",
}
WHOLESALE_PROFILES = 10
# AppArmor profiles that come and go with VMs, containers and snaps.
TRANSIENT_PROFILES = re.compile(r"^(?:libvirt-|lxd-|docker-|snap\.|snap-update-ns\.|snap-|cri-)")
BOOT_SETTLING = timedelta(minutes=10)
SAME_SHUTDOWN = timedelta(minutes=1)  # the audit daemon's end and the shutdown it belongs to
IMAGE_MAKING = timedelta(days=1)  # at most, from an image's first log line to its last


def _shutdowns(context: Context) -> list:
    return [
        parse_time(e.corrected)
        for _, e in context.of("system.shutdown", "system.shutdown_requested", "system.boot")
        if parse_time(e.corrected)
    ]


def _near(moment, times, window=NEAR_SHUTDOWN) -> bool:
    return any(abs(moment - t) <= window for t in times)


def _before_first_start(context: Context, records) -> Callable[[datetime], bool]:
    """Tells whether an audit daemon's end is from before this server's first start: its
    maker's image ran for a while when it was made, and its audit log came along (AlmaLinux's
    cloud images). Such an end is low (John, 2026-12-27), and everything has to agree, so that
    a stop on a server in use never passes for one: the login records hold a shutdown at that
    moment, nothing in the logs is much older, no start is known from before it, nothing at
    all is logged between it and the first start, the audit log begins again after that, and
    the baseline and the previous check are later. Times are the server's own, sorted once:
    the log can hold many such ends."""
    boots, shutdowns, logged = [], [], [t for t, _ in records if t]
    for event in context.events:
        at = parse_time(event.time) or parse_time(event.corrected)
        if at is None:
            continue
        logged.append(at)
        if event.type in ("system.boot", "system.boot_journal"):
            boots.append(at)
        elif event.type == "system.shutdown_record":
            shutdowns.append(at)
    logged.sort()
    shutdowns.sort()
    first = min(boots, default=None)
    checks = [t for t in (context.baseline_time, context.previous_time) if t]
    seen = [parse_time(t) for t in checks]
    if (
        first is None
        or None in seen
        or not any(
            t and t >= first - SAME_SHUTDOWN and line.startswith("type=DAEMON_START")
            for t, line in records
        )
    ):
        return lambda when: False

    def before(when: datetime) -> bool:
        if first <= when or any(t <= when for t in seen):
            return False
        if logged[0] < when - IMAGE_MAKING:
            return False
        near = bisect.bisect_left(shutdowns, when - SAME_SHUTDOWN)
        if near == len(shutdowns) or shutdowns[near] > when + SAME_SHUTDOWN:
            return False
        after = bisect.bisect_right(logged, when + SAME_SHUTDOWN)
        return logged[after] >= first - SAME_SHUTDOWN if after < len(logged) else False

    return before


def _files(snapshot) -> dict[str, dict[str, Any]]:
    if snapshot is None:
        return {}
    return {f["path"]: f for f in snapshot.live.get("log_files", []) if f.get("path")}


@check(
    "logs.cleared",
    "Logs cleared, truncated, replaced or deleted since the previous collection",
    variants=(
        "truncated",
        "deleted",
        "replaced",
        "journal_removed",
        "package_lines",
        "package_record",
    ),
)
def cleared(context: Context) -> list[Finding]:
    """Against the previous bundle's log manifest: a log that is the same file
    (its inode, and its creation time where known) but smaller is truncated, a
    key log gone is deleted, or replaced where a new file stands in its place,
    unless a rotated copy really holds the old log: the same file, no smaller
    (rotation renames it). For a truncated log only, an uncompressed copy made
    since, at least as large, may be rotation too (copytruncate, which leaves
    the log itself in place), or someone doing the same: a key log is then
    reported at low, naming the copy (John, 2026-12-22). A copy that was there
    at the previous collection holds only what it held then. A file merely
    named like a rotated copy proves nothing (anyone with root can create one);
    a compressed copy can't be checked by size, so the log is still reported,
    at medium, naming it."""
    before, now = _files(context.previous_snapshot), _files(context.snapshot)
    if not before or not now:
        return _package_lines(context)
    # A listing cut short on either side: a missing log may just be unlisted.
    complete = not any(
        s is not None and s.live.get("log_manifest_truncated")
        for s in (context.previous_snapshot, context.snapshot)
    )
    findings = []
    listed: dict[Any, list[dict[str, Any]]] = {}
    for earlier in before.values():
        listed.setdefault(earlier.get("inode"), []).append(earlier)

    def rotation(path: str, old: dict[str, Any], how: str) -> tuple[str, str]:
        """("held", its path) if a rotated copy holds the old log; ("copied", its
        path) if one made since is as large, for a log cut short in place;
        ("compressed", its path) if only a compressed one might; else ("", "")."""
        copied = might = ""
        for other, info in now.items():
            if other == path or not other.startswith(path):
                continue
            if not ROTATED.search(other[len(path) :] or "x") or info.get("type") != "f":
                continue
            if holds(old, info):
                return "held", other
            if any(same_file(earlier, info) for earlier in listed.get(info.get("inode"), ())):
                continue  # there at the previous collection, at this name or another
            if other.endswith((".gz", ".xz", ".bz2", ".zst")):
                if (info.get("mtime") or 0) >= (old.get("mtime") or 0):
                    might = other
            elif how == "truncated" and (info.get("size") or 0) >= (old.get("size") or 0) > 0:
                copied = other
        if copied:
            return "copied", copied
        return ("compressed", might) if might else ("", "")

    for path, old in before.items():
        if old.get("type") != "f":
            continue
        current = now.get(path)
        key = bool(KEY_LOGS.search(path))
        if current is None:
            # Even an empty one: without its file, btmp for one records nothing more.
            how = "deleted"
            if not key or not complete:
                continue
        elif same_file(old, current):
            if holds(old, current):
                continue
            how = "truncated"
        elif key and old.get("size") != 0:
            # A new file in its place (`sed -i`, or rm and touch): fine only
            # if rotation moved the old one aside, or it held nothing.
            how = "replaced"
        else:
            continue
        rotated, copy = rotation(path, old, how)
        if rotated == "held" or (rotated == "copied" and not key):
            continue
        band = "low" if rotated == "copied" else "high" if key and not rotated else "medium"
        finding = _cleared(path, how, old, current, band)
        if rotated == "copied":
            finding.summary += f" (a copy as large was made since, unverified: {copy})"
        elif rotated:
            finding.summary += f" (a compressed rotated copy exists, unverified: {copy})"
        findings.append(finding)
    findings += _journal_removed(before, now, complete)
    return findings + _package_lines(context)


HISTORY_FILES = {
    "dpkg": "/var/log/dpkg.log",
    "pacman": "/var/log/pacman.log",
    "rpm": "/var/lib/dnf/history.sqlite",
}


def _package_lines(context: Context) -> list[Finding]:
    """Lines of the package history that the baseline's check, or one since, read and that aren't
    there now. Lines gone from among others are high: rotation takes the oldest. The whole record,
    or all a log file had, gone or begun anew, is medium, as someone freeing space does that too
    (John, 2027-01-01)."""
    section = context.snapshot.sections.get("package_history")
    absent = bool(context.snapshot.live.get("package_history_absent"))
    if section is None or not (section.complete or absent):
        return []  # the coverage says that it wasn't read whole
    now = parse_time(context.collected_at) if context.collected_at else None
    since = min(filter(None, (context.baseline_time, context.previous_time)), default="")
    begins = parse_time(since) if since else None
    # Not those from before the baseline, which accepted it.
    checks = [c for c in context.earlier_checks() if begins and c.collected >= begins]
    earlier = [c.events for c in checks]
    # New unless the last check that could have said so did.
    could = next((c for c in reversed(checks) if c.whole()), None)
    last = package_log.lost(context.events, [could.events] if could else [])
    findings = []
    for manager, one in sorted(package_log.lost(context.events, earlier).items()):
        path, before = HISTORY_FILES.get(manager, manager), last.get(manager)
        cut = one.cut(now or datetime.now(UTC))
        if one.holes:
            lines, band, variant = one.holes, "high", "package_lines"
            title = "Lines are missing from the package history"
            text = f"{len(lines)} change(s) an earlier check read aren't there now, though older"
            text += f" ones are: {_changes(lines)}"
        elif one.emptied:
            lines, band, variant = one.emptied, "medium", "package_record"
            title = "The package history was emptied, deleted or cut short"
            files = {e.source.partition(":")[2] for e in lines}
            path = files.pop() if len(files) == 1 else path
            text = f"none of the {len(lines)} change(s) an earlier check read in "
            text += f"{len(files)} of its files" if files else "this file"
            text += f" is there now, though older ones are, the newest: {_changes(lines[-1:])}"
        elif cut:
            lines, band, variant = cut, "medium", "package_record"
            title = "The package history was emptied, deleted or cut short"
            text = (
                f"none of the {len(lines)} change(s) an earlier check read is there now"
                if one.all_gone
                else f"its oldest {len(lines)} change(s), which an earlier check read, aren't"
                " there now"
            )
            text += f", the newest: {_changes(lines[-1:])}"
        else:
            continue
        findings.append(
            Finding(
                "logs.cleared",
                title,
                COMPROMISE,
                band,
                f"{path}: {text}",
                [f"path:{path}"],
                [],
                new=could is None
                or (before is not None and bool(before.holes or before.emptied or before.early)),
                variant=variant,
            )
        )
    return findings


def _changes(lines: list[Event]) -> str:
    shown = []
    for event in lines[-3:][::-1]:
        fields = event.fields
        version = fields.get("version") or fields.get("previous") or ""
        day = str(event.corrected or event.time)[:10]
        shown.append(f"{event.type.split('.')[-1]} {fields.get('name')} {version} ({day})")
    more = f"; and {len(lines) - 3} more" if len(lines) > 3 else ""
    return "; ".join(shown) + more


def _journal_removed(before, now, complete) -> list[Finding]:
    """The persistent journal's folder or its active file gone (rm -rf
    /var/log/journal/*: journald then quietly keeps logs in memory only)."""
    if not complete:
        return []
    gone = sorted(
        path
        for path, info in before.items()
        if (path.endswith("/system.journal") or path == "/var/log/journal") and path not in now
    )
    return [
        Finding(
            "logs.cleared",
            "The persistent journal was removed",
            COMPROMISE,
            "high",
            f"{path} was there at the previous collection and isn't now",
            [f"path:{path}"],
            [],
            variant="journal_removed",
        )
        for path in gone[:5]
    ]


def _cleared(path, how, old, current, band) -> Finding:
    size = f"{old.get('size')} bytes" + (
        f" → {current.get('size')} bytes, {'same inode' if how == 'truncated' else 'a new file'}"
        if current
        else ""
    )
    return Finding(
        "logs.cleared",
        f"A log was {how} since the previous collection",
        COMPROMISE,
        band,
        f"{path}: {size}",
        [f"path:{path}"],
        [],
        variant=how,
    )


@check(
    "logs.stopped",
    "Logging or audit stopped, audit rules removed, audit switched off",
    variants=("unit", "audit_daemon", "audit_image", "audit_rules", "not_running", "moved"),
)
def stopped(context: Context) -> list[Finding]:
    shutdowns = _shutdowns(context)
    findings = []
    starts = [
        (str(e.fields.get("what") or ""), parse_time(e.corrected))
        for _, e in context.of("unit.started")
    ]
    for index, event in context.of("unit.stopped", "unit.failed"):
        what = str(event.fields.get("what") or event.fields.get("unit") or "")
        when = parse_time(event.corrected)
        if not LOGGING_UNITS.search(what) or when is None or _near(when, shutdowns):
            continue
        if any(name == what and t and timedelta(0) <= t - when <= RESTART for name, t in starts):
            continue  # restarted (an update, needrestart): not stopped
        findings.append(
            Finding(
                "logs.stopped",
                "A logging or audit service was stopped",
                COMPROMISE,
                "high",
                f"{what} ({event.type.split('.')[1]}) at {event.corrected}, not during a"
                " shutdown and not started again",
                [],
                [{"event": index}],
                event.corrected,
                event.corrected,
                variant="unit",
            )
        )
    records = []
    for line in context.snapshot.live.get("audit_records", []):
        stamp = _AUDIT_TIME.search(line)
        records.append((datetime.fromtimestamp(int(stamp.group(1)), UTC) if stamp else None, line))
    daemon_starts = [t for t, line in records if t and line.startswith("type=DAEMON_START")]
    rule_adds = [t for t, line in records if t and ADD_RULE.search(line)]
    removals = []
    before_first_start = _before_first_start(context, records)
    for when, line in records:
        if AUDIT_DAEMON_END.search(line):
            if when is None or _near(when, shutdowns):
                continue
            if any(timedelta(0) <= t - when <= RESTART for t in daemon_starts):
                continue  # restarted (an update's condrestart)
            if before_first_start(when):
                findings.append(
                    _audit(
                        "The audit log ends once before this server's first start",
                        line,
                        when,
                        "audit_image",
                        band="low",
                    )
                )
                continue
            findings.append(
                _audit(
                    "The audit daemon stopped, not during a shutdown", line, when, "audit_daemon"
                )
            )
        elif line.startswith("type=CONFIG_CHANGE") and audit_disabled(line):
            findings.append(_audit("Auditing was switched off", line, when, "audit_rules"))
        elif line.startswith("type=CONFIG_CHANGE") and REMOVE_RULE.search(line):
            # augenrules deletes every rule before loading them again: a
            # removal followed by additions within seconds is a reload.
            if when and any(timedelta(0) <= t - when <= RELOAD for t in rule_adds):
                continue
            removals.append((when, line))
    if removals:
        first = removals[0]
        findings.append(
            _audit(
                f"Audit rules were removed ({len(removals)}) and not loaded again",
                first[1],
                first[0],
                "audit_rules",
            )
        )
    changes = context.changes("logging")
    unknown = (context.items("logging").get("services") or {}).get("known") is False
    if changes is not None and not unknown:
        findings += _moved("service", changes, context)
        for key in changes["removed"]:
            if key.startswith("service: "):
                findings.append(
                    Finding(
                        "logs.stopped",
                        "A logging service that ran at the baseline isn't running",
                        COMPROMISE,
                        "high",
                        key.split(": ", 1)[1],
                        [f"program:{key.split(': ', 1)[1]}"],
                        [context.change_ref("logging", key, "removed")],
                        new=context.new_since_previous("logging", key),
                        uncertain=context.uncertain("logging"),
                        variant="not_running",
                    )
                )
    return findings


def _moved(kind: str, changes, context: Context) -> list[Finding]:
    """A service or agent now running from a different file (a fake with
    its name, in /dev/shm say)."""
    found = []
    for key, fields in changes["changed"].items():
        if not key.startswith(f"{kind}: ") or "exe" not in fields:
            continue
        old, new = fields["exe"]
        found.append(
            Finding(
                "logs.stopped" if kind == "service" else "agent.stopped",
                f"A {'logging service' if kind == 'service' else 'security agent'} runs from a"
                " different file than at the baseline",
                COMPROMISE,
                "high",
                f"{key.split(': ', 1)[1]}: {old} → {new}",
                [f"program:{key.split(': ', 1)[1]}"],
                [context.change_ref("logging", key, "changed")],
                new=context.new_since_previous("logging", key),
                variant="moved",
            )
        )
    return found


def _audit(title, line, when, variant, band="high") -> Finding:
    at = when.isoformat() if when else None
    return Finding(
        "logs.stopped",
        title,
        COMPROMISE,
        band,
        line[:300],
        [],
        [],
        at,
        at,
        variant=variant,
    )


@check(
    "logs.journald_config", "journald set to keep nothing, or nothing on disk", needs_baseline=True
)
def journald(context: Context) -> list[Finding]:
    changes = context.changes("logging")
    changed = changes["changed"].get("journald") if changes else None
    now = (context.items("logging").get("journald") or {}).get("storage")
    if not changed or now not in ("none", "volatile"):
        return []
    return [
        Finding(
            "logs.journald_config",
            "journald was set to keep logs only in memory, or not at all",
            COMPROMISE,
            "high",
            f"Storage={now} since the baseline",
            [],
            [context.change_ref("logging", "journald", "changed")],
            new=context.new_since_previous("logging", "journald"),
        )
    ]


@check(
    "history.disabled",
    "Shell history switched off: linked to /dev/null, emptied, or disabled in start-up files",
    variants=("link", "emptied", "deleted", "startup"),
)
def history(context: Context) -> list[Finding]:
    findings = []
    for path, item in context.items("shell_history").items():
        target = str(item.get("link_target") or "")
        if item.get("type") == "l" and target in ("/dev/null", "../dev/null", "../../dev/null"):
            findings.append(
                Finding(
                    "history.disabled",
                    "A shell history file is a link to /dev/null",
                    COMPROMISE,
                    "high",
                    path,
                    [f"path:{path}"],
                    [{"item": ["shell_history", path]}],
                    variant="link",
                )
            )
    changes = context.changes("shell_history")
    if changes is not None and changes.get("comparable", True):
        for path in changes["removed"]:
            findings.append(
                Finding(
                    "history.disabled",
                    "A shell history file was deleted",
                    COMPROMISE,
                    "medium",
                    path,
                    [f"path:{path}"],
                    [context.change_ref("shell_history", path, "removed")],
                    new=context.new_since_previous("shell_history", path),
                    variant="deleted",
                )
            )
    if changes is not None:
        for path, fields in changes["changed"].items():
            size = fields.get("size")
            if isinstance(size, (list, tuple)) and len(size) == 2 and size[0] and not size[1]:
                findings.append(
                    Finding(
                        "history.disabled",
                        "A shell history file was emptied",
                        COMPROMISE,
                        "medium",
                        f"{path}: {size[0]} bytes → 0",
                        [f"path:{path}"],
                        [context.change_ref("shell_history", path, "changed")],
                        new=context.new_since_previous("shell_history", path),
                        variant="emptied",
                    )
                )
    for path, item in context.items("startup").items():
        if item.get("disables_history"):
            findings.append(
                Finding(
                    "history.disabled",
                    "A start-up file switches shell history off",
                    COMPROMISE,
                    "high",
                    f"{path} (unset HISTFILE, HISTSIZE=0, HISTFILE=/dev/null or set +o history)",
                    [f"path:{path}"],
                    [{"item": ["startup", path]}],
                    variant="startup",
                )
            )
    return findings


@check(
    "mac.disabled",
    "SELinux enforcement or AppArmor profiles turned down",
    variants=("selinux", "selinux_audit", "apparmor"),
)
def mac(context: Context) -> list[Finding]:
    findings = []
    for line in context.snapshot.live.get("audit_records", []):
        if enforcing_off(line):
            findings.append(
                Finding(
                    "mac.disabled",
                    "SELinux enforcement was switched off (setenforce 0)",
                    COMPROMISE,
                    "high",
                    line[:300],
                    [],
                    [],
                    variant="selinux_audit",
                )
            )
    changes = context.changes("logging")
    if changes is None:
        return findings
    selinux = changes["changed"].get("selinux")
    if selinux:
        mode = context.items("logging").get("selinux", {})
        if mode.get("mode") in ("permissive", "absent", "unknown") or mode.get("configured") in (
            "permissive",
            "disabled",
        ):
            findings.append(
                Finding(
                    "mac.disabled",
                    "SELinux was turned down since the baseline",
                    COMPROMISE,
                    "high",
                    f"now {mode.get('mode')}, configured {mode.get('configured')}",
                    [],
                    [context.change_ref("logging", "selinux", "changed")],
                    new=context.new_since_previous("logging", "selinux"),
                    variant="selinux",
                )
            )
    unloaded = sorted(
        k.split(": ", 1)[1]
        for k in changes["removed"]
        if k.startswith("apparmor: ") and not TRANSIENT_PROFILES.match(k.split(": ", 1)[1])
    )
    relaxed = sorted(
        k.split(": ", 1)[1]
        for k, fields in changes["changed"].items()
        if k.startswith("apparmor: ")
        and not TRANSIENT_PROFILES.match(k.split(": ", 1)[1])
        and isinstance(fields.get("mode"), (list, tuple))
        and fields["mode"][0] == "enforce"
    )
    profiles_then = [
        k.split(": ", 1)[1]
        for k in list(changes["removed"]) + list(context.items("logging"))
        if k.startswith("apparmor: ")
    ]
    before = sum(1 for name in profiles_then if not TRANSIENT_PROFILES.match(name))
    changed = len(unloaded) + len(relaxed)
    # Most of them, or many (an upgrade or a removed package touches a few).
    wholesale = changed >= WHOLESALE_PROFILES or (before and changed * 2 > before)
    if unloaded or relaxed:
        shown = ", ".join((unloaded + relaxed)[:5])
        more = len(unloaded) + len(relaxed) - 5
        findings.append(
            Finding(
                "mac.disabled",
                "AppArmor profiles were unloaded or stopped enforcing",
                COMPROMISE,
                # Most or all of them: someone turned AppArmor down. A few:
                # an upgrade, a removed package.
                "high" if wholesale else "medium",
                f"{len(unloaded)} unloaded, {len(relaxed)} no longer enforcing: {shown}"
                + (f" and {more} more" if more > 0 else ""),
                [],
                [context.change_ref("logging", f"apparmor: {n}", "removed") for n in unloaded[:20]],
                new=True,
                uncertain=context.uncertain("logging"),
                variant="apparmor",
                entities_complete=False,
            )
        )
    return findings


@check(
    "agent.stopped",
    "Security agents that ran at the baseline and don't now",
    needs_baseline=True,
    variants=("moved",),
)
def agents(context: Context) -> list[Finding]:
    changes = context.changes("logging")
    if (context.items("logging").get("services") or {}).get("known") is False:
        return []  # no process listing this time: nothing to say
    return _moved("agent", changes, context) + [
        Finding(
            "agent.stopped",
            "A security agent that ran at the baseline isn't running",
            COMPROMISE,
            "high",
            key.split(": ", 1)[1],
            [f"program:{key.split(': ', 1)[1]}"],
            [context.change_ref("logging", key, "removed")],
            new=context.new_since_previous("logging", key),
            uncertain=context.uncertain("logging"),
        )
        for key in changes["removed"]
        if key.startswith("agent: ")
    ]


@check("clock.jump", "The system clock set by hand (not at boot)")
def clock(context: Context) -> list[Finding]:
    boots = [
        parse_time(e.corrected)
        for _, e in context.of("system.boot", "system.boot_journal")
        if parse_time(e.corrected)
    ]
    running = {
        str(p.get("exe") or "").rsplit("/", 1)[-1]
        for p in context.snapshot.live.get("processes", [])
    }
    synced = bool(running & NTP_DAEMONS)
    findings = []
    for index, event in context.of("system.clock_changed"):
        if str(event.fields.get("pid") or "1") != "1":
            continue  # a user's own systemd manager reporting it, not the system's
        when = parse_time(event.corrected)
        if when is None or any(timedelta(0) <= when - b <= BOOT_SETTLING for b in boots):
            continue
        findings.append(
            Finding(
                "clock.jump",
                "The system clock was changed",
                COMPROMISE,
                "low" if synced else "medium",
                f"at {event.corrected}"
                + (" (a time synchronisation daemon is running)" if synced else ""),
                [],
                [{"event": index}],
                event.corrected,
                event.corrected,
            )
        )
    return findings
