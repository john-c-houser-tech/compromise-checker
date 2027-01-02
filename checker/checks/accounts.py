"""Accounts and authentication (DESIGN.md §8.3)."""

from __future__ import annotations

import json
import posixpath
import re
from collections import defaultdict
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from checker.checks import (
    COMPROMISE,
    HYGIENE,
    Context,
    Finding,
    check,
    line_order,
    parse_time,
    span,
)
from checker.checks.citing import cite
from checker.checks.packaged import (
    DATES,
    NEW_VARIANT,
    VARIANT,
    config_result,
    explains,
    from_new_package,
    package_own,
    unverified_note,
    updated,
)
from checker.checks.web import WEB_USERS, look
from checker.events import _SOURCE_ONLY, DUPLICATE_NEAR

SYSTEM_UID_MAX = 999  # service accounts: 1-999 (login.defs SYS_UID_MAX)
NO_LOGIN = ("nologin", "false", "sync", "shutdown", "halt")
ROOT_GROUPS = {
    "root",
    "wheel",
    "sudo",
    "admin",
    "docker",
    "lxd",
    "incus-admin",
    "libvirt",
    "disk",
    "kmem",
    "shadow",
}
LOG_GROUPS = {"adm", "systemd-journal"}
# A "too many failures" line repeats the last attempt, so it isn't counted.
FAILURES = ("ssh.login.failed", "ssh.invalid_user", "auth.failure")
GUESSES_BEFORE_SUCCESS = 5
GUESSING_WINDOW = timedelta(hours=24)
SENSITIVE_SSHD = {
    "permitrootlogin",
    "port",
    "listenaddress",
    "authorizedkeysfile",
    "authorizedkeyscommand",
    "authorizedkeyscommanduser",
    "authorizedprincipalsfile",
    "authorizedprincipalscommand",
    "trustedusercakeys",
    "passwordauthentication",
    "permitemptypasswords",
    "kbdinteractiveauthentication",
    "challengeresponseauthentication",
    "usepam",
    "forcecommand",
    "permituserenvironment",
    "acceptenv",
    "gatewayports",
    "permittunnel",
    "allowusers",
    "allowgroups",
    "denyusers",
    "denygroups",
    "include",
    "match",
    "subsystem",
}


def base_name(key: str) -> str:
    return key.split(" #", 1)[0]


def can_log_in(shell: str | None) -> bool:
    """An empty shell field means /bin/sh; None: not known."""
    if shell is None:
        return False
    return not str(shell).rsplit("/", 1)[-1].startswith(NO_LOGIN)


# A password status that lets someone log in: a hash, or none at all.
OPENS = {"set", "empty"}


def is_service(uid) -> bool:
    return isinstance(uid, int) and (0 < uid <= SYSTEM_UID_MAX or uid == 65534)


# --- Accounts -------------------------------------------------------------------------


@check("account.uid0", "Accounts with UID 0 besides root; duplicate names and UIDs")
def uid0(context: Context) -> list[Finding]:
    accounts = context.items("accounts")
    uncertain = context.uncertain("accounts")
    findings = []
    by_uid = defaultdict(list)
    for key, item in accounts.items():
        by_uid[item.get("uid")].append(key)
        if key != base_name(key):
            findings.append(
                Finding(
                    "account.uid0",
                    "An account name listed twice",
                    COMPROMISE,
                    "high",
                    f"{base_name(key)} appears again (UID {item.get('uid')}); the system uses"
                    " the first entry",
                    [f"account:{base_name(key)}"],
                    [{"item": ["accounts", key]}, {"item": ["accounts", base_name(key)]}],
                    uncertain=uncertain,
                )
            )
        elif item.get("uid") == 0 and key != "root":
            findings.append(
                Finding(
                    "account.uid0",
                    "An account other than root has UID 0",
                    COMPROMISE,
                    "critical",
                    f"{key} has UID 0: it is root under another name",
                    [f"account:{key}"],
                    [{"item": ["accounts", key]}],
                    uncertain=uncertain,
                )
            )
    for uid, keys in sorted(by_uid.items(), key=lambda x: str(x[0])):
        names = sorted({base_name(k) for k in keys})
        if uid != 0 and len(names) > 1:
            findings.append(
                Finding(
                    "account.uid0",
                    "Accounts sharing a UID",
                    COMPROMISE,
                    "medium",
                    f"UID {uid}: {', '.join(names)}",
                    [f"account:{n}" for n in names],
                    [{"item": ["accounts", k]} for k in keys],
                    uncertain=uncertain,
                )
            )
    return findings


@check(
    "account.changes",
    "New and removed accounts; service accounts able to log in",
    needs_baseline=True,
    variants=("new", "removed", "root_group", "service_login"),
)
def account_changes(context: Context) -> list[Finding]:
    diff = context.changes("accounts")
    uncertain = context.uncertain("accounts")
    findings = []
    for key, item in diff["added"].items():
        if key != base_name(key):
            continue  # a duplicate name: account.uid0 reports it
        findings.append(
            Finding(
                "account.changes",
                "A new account",
                COMPROMISE,
                "medium",
                f"{key} (UID {item.get('uid')}, shell {item.get('shell')})",
                [f"account:{key}"],
                [context.change_ref("accounts", key, "added")],
                new=context.new_since_previous("accounts", key),
                uncertain=uncertain,
                variant="new",
            )
        )
    if diff["comparable"]:
        for key in diff["removed"]:
            findings.append(
                Finding(
                    "account.changes",
                    "An account was removed",
                    COMPROMISE,
                    "low",
                    key,
                    [f"account:{base_name(key)}"],
                    [context.change_ref("accounts", key, "removed")],
                    new=context.new_since_previous("accounts", key),
                    variant="removed",
                )
            )
    accounts = context.items("accounts")
    privileged_gids = {
        item.get("gid"): base_name(key)
        for key, item in context.items("groups").items()
        if base_name(key) in ROOT_GROUPS | LOG_GROUPS and item.get("gid") is not None
    }
    privileged_gids.setdefault(0, "root")

    def primary(key: str, gid, how: str, summary: str) -> None:
        group = privileged_gids[gid]
        findings.append(
            Finding(
                "account.changes",
                "A new account whose primary group is root-equivalent"
                if how == "added"
                else "An account's primary group became root-equivalent",
                COMPROMISE,
                "high" if group in ROOT_GROUPS else "medium",
                summary.format(group=group),
                [f"account:{key}", f"group:{group}"],
                [context.change_ref("accounts", key, how)],
                new=context.new_since_previous("accounts", key),
                uncertain=uncertain,
                variant="root_group",
            )
        )

    for key, item in diff["added"].items():
        if key == base_name(key) and item.get("gid") in privileged_gids:
            primary(
                key, item["gid"], "added", f"{key}: primary group {{group}} (GID {item['gid']})"
            )
    for key, fields in diff["changed"].items():
        item = accounts.get(key, {})
        uid = item.get("uid")
        if "gid" in fields and fields["gid"][1] in privileged_gids:
            old, new = fields["gid"]
            primary(key, new, "changed", f"{key}: primary group now {{group}} (GID {old} → {new})")
        if not is_service(uid):
            continue
        gained = []
        if (
            "shell" in fields
            and can_log_in(fields["shell"][1])
            and not can_log_in(fields["shell"][0])
        ):
            gained.append(f"a login shell ({fields['shell'][1] or '/bin/sh'})")
        status = fields.get("shadow_status")
        if status and status[1] in OPENS and status[0] not in OPENS:
            gained.append("no password at all" if status[1] == "empty" else "a password")
        elif "password" in fields:  # a hash (or nothing) written into /etc/passwd itself
            old, new = ((p or {}).get("status") for p in fields["password"])
            if new in OPENS and old not in OPENS:
                gained.append(
                    "no password at all" if new == "empty" else "a password in /etc/passwd"
                )
        if gained:
            findings.append(
                Finding(
                    "account.changes",
                    "A service account can now log in",
                    COMPROMISE,
                    "medium",
                    f"{key} (UID {uid}) gained {' and '.join(gained)}",
                    [f"account:{key}"],
                    [context.change_ref("accounts", key, "changed")],
                    new=context.new_since_previous("accounts", key),
                    uncertain=uncertain,
                    variant="service_login",
                )
            )
    return findings


LOG_CHANGE_VARIANTS = (
    "created",
    "deleted",
    "modified",
    "renamed",
    "locked",
    "unlocked",
    "group_created",
    "group_member_added",
    "group_member_removed",
    "group_members_set",
)


NO_LOGIN_SHELL = re.compile(r"(?:^|/)(?:nologin|false)$")
# How close to a package's install an account it made is logged.
PACKAGE_WINDOW = timedelta(minutes=15)


def _package_installs(context: Context) -> list[datetime]:
    times = []
    for item in context.items("packages").values():
        try:
            times.append(datetime.fromtimestamp(float(item["installed"]), UTC))
        except (KeyError, TypeError, ValueError, OverflowError):
            continue
    return times


SETUP_WINDOW = timedelta(days=1)  # how long before its first check the setup can have run
SETUP_GROUP_NEAR = timedelta(seconds=10)  # useradd's user group, logged with the account


def _made_for_this_tool(context: Context) -> set[int]:
    """The event indices of the account this tool signs in as, created by
    its setup, and of that account's own group (plan first-check-false-
    alarms, decision 3). Only when the setup made a new account (not an
    operator's own or root), at the host's first collection, and only the
    last creation of the name, within a day before it, not deleted or
    renamed since, whose UID is the account's now, with a primary group that
    isn't root's or another root-equivalent; its group only when created
    within seconds of it with that GID. Anything else counts as before, and
    so does an earlier attempt's deletion: nothing tells it from someone
    else's account going."""
    name = context.scanner
    if not name or not context.scanner_new or context.previous_time is not None:
        return set()
    collected = parse_time(context.collected_at)
    if collected is None:
        return set()
    named = [
        (index, event, parse_time(event.corrected))
        for index, event in context.of("account.", "group.")
        if name in (event.fields.get(k) for k in ("user", "old_user", "group"))
    ]
    made = [(i, e, at) for i, e, at in named if e.type == "account.created" and at is not None]
    if not made:
        return set()
    index, event, at = max(made, key=lambda m: m[2])
    if not timedelta(0) <= collected - at <= SETUP_WINDOW:
        return set()
    if any(
        e.type in ("account.deleted", "account.renamed") and later is not None and later >= at
        for _, e, later in named
    ):
        return set()
    current = context.items("accounts").get(name) or {}
    gid = current.get("gid")
    privileged = {0} | {
        item.get("gid")
        for key, item in context.items("groups").items()
        if base_name(key) in ROOT_GROUPS and item.get("gid") is not None
    }
    uid = event.fields.get("uid")
    if gid is None or gid in privileged or uid is None or str(uid) != str(current.get("uid")):
        return set()
    found = {index}
    group = context.items("groups").get(name) or {}
    if group.get("gid") == gid:
        found |= {
            i
            for i, e, when in named
            if e.type == "group.created"
            and e.fields.get("group") == name
            and when is not None
            and abs(when - at) <= SETUP_GROUP_NEAR
        }
    return found


def _package_account(context: Context, event, installs: list[datetime]) -> bool:
    """A package's own account: logged within minutes of a package being
    installed (no terminal is no proof: any script has none), a system UID,
    and no login shell, both as logged and as it is now. Such an account,
    or such an account's group membership, is low: the install is the
    change worth knowing (software.packages). Packages create the web
    accounts too (nginx, apache on RHEL), but a web account joining a group
    is never a package's: it is what a web shell would gain."""
    fields = event.fields
    user = fields.get("user")
    if event.type != "account.created" and user in WEB_USERS:
        return False
    at = parse_time(event.corrected)
    if at is None or not any(abs(at - t) <= PACKAGE_WINDOW for t in installs):
        return False
    current = context.items("accounts").get(user) or {}
    uid = fields.get("uid") if fields.get("uid") is not None else current.get("uid")
    try:
        if uid is None or not 0 < int(uid) <= SYSTEM_UID_MAX:
            return False
    except (TypeError, ValueError):
        return False
    if event.type == "account.created":
        if fields.get("origin") != "none":
            return False  # made at a terminal (or not said): someone's hand
        if not NO_LOGIN_SHELL.search(str(fields.get("shell") or "")):
            return False
    shells = [s for s in (current.get("shell"),) if s] or [fields.get("shell")]
    return all(s and NO_LOGIN_SHELL.search(str(s)) for s in shells)


_LOGGED = ("account.", "group.")


# How far apart two logs may time one change (#253): the journal stamps it when the
# program sent it, rsyslog when it got it, so the same line can fall either side of a second.
_NEAR = DUPLICATE_NEAR  # the same window merge_duplicates uses (#256)


def _line(event) -> tuple[Any, ...]:
    return (event.source, event.type, event.time, event.line)


def _said(event) -> str | None:
    """What a logged change says, the same whichever log it was read from: its type and
    every field the line gives (process, account, group, UID, shell, members, the old name…),
    leaving out what only one kind of log carries (checker.events, as for duplicates). None
    without a process: then only the line itself, as read, identifies it."""
    if not event.fields.get("pid"):
        return None
    fields = {k: v for k, v in event.fields.items() if k not in _SOURCE_ONLY}
    return json.dumps([event.type, fields], sort_keys=True, default=str)


class _Logged:
    """The account changes a bundle's own logs held: by the line as read, and by what each
    says with when (the host's own clock, not one corrected by a run's measured offset). A
    host whose journal doesn't survive a reboot (the RHEL family's default) has the baseline's
    changes only in /var/log/secure afterwards, to the second and in syslog's form."""

    def __init__(self, events) -> None:
        self._lines = set()
        self._times: dict[str, list[datetime]] = {}
        for event in events:
            self._lines.add(_line(event))
            said, when = _said(event), parse_time(event.time)
            if said is not None and when is not None:
                self._times.setdefault(said, []).append(when)

    def __contains__(self, event) -> bool:
        if _line(event) in self._lines:
            return True
        said, when = _said(event), parse_time(event.time)
        if said is None or when is None:
            return False
        try:
            return any(abs(when - then) <= _NEAR for then in self._times.get(said, ()))
        except TypeError:  # a time with no zone beside one with: not comparable, not the same
            return False


@check(
    "account.log_changes",
    "Account and group changes recorded in the logs",
    variants=LOG_CHANGE_VARIANTS,
)
def log_changes(context: Context) -> list[Finding]:
    findings = []
    installs = _package_installs(context)
    # What the baseline's own result was given: an event it logged too was shown there.
    shown = _Logged(e for e in context.baseline_events() if e.type.startswith(_LOGGED))
    made_for_tool = _made_for_this_tool(context)
    for index, event in context.of("account.", "group."):
        if event.type == "account.password_changed":
            continue  # account.password reports it
        f = event.fields
        group = f.get("group")
        privileged = group in ROOT_GROUPS and event.type in (
            "group.member_added",
            "group.members_set",
        )
        band = (
            "high"
            if privileged
            else "medium"
            if event.type in ("account.created", "group.member_added")
            and not _package_account(context, event, installs)
            else "low"
        )
        # In the baseline bundle's own logs too: its result showed it, and the accounts and
        # groups it left are the baseline's to compare with. Still in the logs at every later
        # check, it would count again each time. A privileged change still does. One the
        # baseline didn't log (its log reading cut short, a source it lacked) still counts.
        before_baseline = event in shown
        if before_baseline and not privileged:
            band = "info"
        setup = not privileged and index in made_for_tool
        if setup:
            band = "info"
        who = f.get("user") or ""
        summary = (
            event.type.split(".", 1)[1].replace("_", " ")
            + ": "
            + " ".join(
                str(v)
                for v in (
                    who,
                    f"group {group}" if group else "",
                    f"UID {f['uid']}" if f.get("uid") else "",
                )
                if v
            )
        )
        if setup:
            summary = summary.strip() + " (made by this tool's setup, before this first check)"
        elif before_baseline and not privileged:
            summary = summary.strip() + " (before the baseline)"
        findings.append(
            Finding(
                "account.log_changes",
                "An account or group was changed (from the logs)",
                COMPROMISE,
                band,
                summary.strip(),
                [
                    e
                    for e in (f"account:{who}" if who else "", f"group:{group}" if group else "")
                    if e
                ],
                [{"event": index}],
                event.corrected,
                event.corrected,
                variant=event.type.replace("account.", "").replace("group.", "group_"),
            )
        )
    return findings


_SUDO_USER = re.compile(r"[a-z_][a-z0-9_.-]{0,31}\$?")


def _sudo_who(rule: str) -> list[str]:
    """Everyone a sudoers line grants to, as entities, so a chain can follow
    the account and a whitelist rule must cover them all: its user list
    (`eve, bob ALL=…`, `%wheel ALL=…`), when every member is a plain user
    or `%group`. A list with anything else (an alias, `ALL`, `#uid`,
    `+netgroup`, `!negation`) names no one plainly: no entities, so only a
    broad rule can match it."""
    head = rule.split("=", 1)[0]
    if not head.strip() or head.split(None, 1)[0] in ("Defaults", "#include", "#includedir"):
        return []
    # Not re.sub(r"\s*,\s*"): on a long run of spaces it took time growing with
    # the square of its length (GHSA-385g-frwq-wq4j).
    users = ",".join(part.strip() for part in head.strip().split(",")).split(None, 1)[0]
    found = []
    for member in users.split(","):
        if member.startswith("%") and _SUDO_USER.fullmatch(member[1:]):
            found.append(f"group:{member[1:]}")
        elif _SUDO_USER.fullmatch(member):
            found.append(f"account:{member}")
        else:
            return []
    return found


def _orders(context: Context, module: str, moved: Callable, section: str) -> Iterator[tuple]:
    """(path, what moved since the baseline, what its findings have in common) for each file whose
    lines are in another order. New unless the previous check saw the same."""
    then = {
        path: (old, now)
        for path, old, now in line_order.both(
            context.baseline_snapshot, context.previous_snapshot or context.snapshot, module
        )
    }
    for path, old, now in line_order.both(context.baseline_snapshot, context.snapshot, module):
        try:
            found = moved(path, old, now)
            if not found:
                continue
            had = context.previous_snapshot is not None and path in then
            same = had and moved(path, *then[path]) == found
        except line_order.TooMany:
            context.gaps.append(f"{path}: too many lines moved to compare their order")
            continue
        yield path, found, {"new": not same, "uncertain": context.uncertain(section)}


def _some(lines: list[str]) -> str:
    return "; ".join(lines[:3]) + (f"; and {len(lines) - 3} more" if len(lines) > 3 else "")


@check("sudo.rules", "New sudo rights", needs_baseline=True, variants=("order",))
def sudo_rules(context: Context) -> list[Finding]:
    diff = context.changes("sudo_rules")
    uncertain = context.uncertain("sudo_rules")
    findings = []
    for key, item in diff["added"].items():
        rule = key.split(": ", 1)[-1]
        nopasswd = "NOPASSWD" in rule.upper()
        findings.append(
            Finding(
                "sudo.rules",
                "A new sudo rule" + (" without a password (NOPASSWD)" if nopasswd else ""),
                COMPROMISE,
                "high",
                f"{item.get('path')}: {rule}",
                [f"path:{item.get('path')}", *_sudo_who(rule)],
                [context.change_ref("sudo_rules", key, "added")],
                new=context.new_since_previous("sudo_rules", key),
                uncertain=uncertain,
            )
        )
    for path, lines, common in _orders(
        context, "sudoers", lambda _, old, now: line_order.sudoers_moved(old, now), "sudo_rules"
    ):
        who = list(dict.fromkeys(w for line in lines for w in _sudo_who(line)))
        findings.append(
            Finding(
                "sudo.rules",
                "sudo rules are in another order",
                COMPROMISE,
                "high",
                f"{path}: the last rule that applies counts, and these stand elsewhere among the"
                f" rules than at the baseline: {_some(lines)}",
                [f"path:{path}", *who],
                [{"item": ["sudo_rules", f"{path}: {line}"]} for line in lines[:20]],
                variant="order",
                **common,
            )
        )
    return findings


@check("group.privileged", "New members of root-equivalent groups", needs_baseline=True)
def privileged_groups(context: Context) -> list[Finding]:
    diff = context.changes("groups")
    uncertain = context.uncertain("groups")
    findings = []
    added_members: dict[str, tuple[list[str], str]] = {}
    for key, item in diff["added"].items():
        added_members[key] = (item.get("members") or [], "added")
    for key, fields in diff["changed"].items():
        if "members" in fields:
            old, new = fields["members"]
            added_members[key] = (sorted(set(new or []) - set(old or [])), "changed")
    for key, (members, how) in sorted(added_members.items()):
        group = base_name(key)
        if not members or group not in ROOT_GROUPS | LOG_GROUPS:
            continue
        root = group in ROOT_GROUPS
        findings.append(
            Finding(
                "group.privileged",
                "New members of a root-equivalent group"
                if root
                else "New members of a log-reading group",
                COMPROMISE,
                "high" if root else "medium",
                f"{group}: {', '.join(members)}",
                [f"group:{group}"] + [f"account:{m}" for m in members],
                [context.change_ref("groups", key, how)],
                new=context.new_since_previous("groups", key),
                uncertain=uncertain,
            )
        )
    return findings


# --- SSH keys and logins ----------------------------------------------------------------


@check(
    "ssh.authorized_keys",
    "New, changed or unattributed authorized SSH keys",
    variants=("unattributed", "new_key", "options"),
)
def authorized_keys(context: Context) -> list[Finding]:
    findings = []
    uncertain = context.uncertain("authorized_keys")
    for key, item in context.items("authorized_keys").items():
        if item.get("account") is None or item.get("unattributed"):
            findings.append(
                Finding(
                    "ssh.authorized_keys",
                    "An authorized key that belongs to no local account",
                    HYGIENE,
                    "medium",
                    f"{item.get('fingerprint')} in {item.get('path')}",
                    [f"key:{item.get('fingerprint')}", f"path:{item.get('path')}"],
                    [{"item": ["authorized_keys", key]}],
                    variant="unattributed",
                )
            )
    diff = context.changes("authorized_keys")
    if diff is None:
        return findings
    for key, item in diff["added"].items():
        owner = item.get("account") or item.get("home") or "?"
        findings.append(
            Finding(
                "ssh.authorized_keys",
                "A new authorized SSH key",
                COMPROMISE,
                "high",
                f"{owner}: {item.get('type')} {item.get('fingerprint')} in {item.get('path')}",
                [f"account:{owner}", f"key:{item.get('fingerprint')}"],
                [context.change_ref("authorized_keys", key, "added")],
                new=context.new_since_previous("authorized_keys", key),
                uncertain=uncertain,
                variant="new_key",
            )
        )
    for key, fields in diff["changed"].items():
        owner = key.split(" ", 1)[0]
        findings.append(
            Finding(
                "ssh.authorized_keys",
                "An authorized SSH key's options changed",
                COMPROMISE,
                "medium",
                f"{key}: {', '.join(sorted(fields))}",
                [f"account:{owner}"],
                [context.change_ref("authorized_keys", key, "changed")],
                new=context.new_since_previous("authorized_keys", key),
                uncertain=uncertain,
                variant="options",
            )
        )
    return findings


_RHOST = re.compile(r"\brhost=(\S+)")


def _address(event) -> str | None:
    if event.type == "auth.failure":
        match = _RHOST.search(str(event.fields.get("rest") or ""))
        return match.group(1) if match else None
    return event.fields.get("address")


@check("ssh.guessed", "Failed logins followed by success from the same source")
def guessed(context: Context) -> list[Finding]:
    """One wrong password is logged several times (sshd's line, PAM's, an
    invalid-user line): attempts are counted once per connection port and
    second, and PAM's failures only for addresses sshd logged none for."""
    sshd: dict[str, dict] = defaultdict(dict)
    pam: dict[str, dict] = defaultdict(dict)
    for index, event in context.of(*FAILURES):
        address = _address(event)
        moment = parse_time(event.corrected)
        if not address or moment is None:
            continue
        target = pam if event.type == "auth.failure" else sshd
        key = (event.fields.get("port"), moment.replace(microsecond=0))
        target[address].setdefault(key, (moment, index))
    failures = {
        address: sorted((sshd.get(address) or pam.get(address)).values())
        for address in set(sshd) | set(pam)
    }
    findings = []
    for index, event in context.of("ssh.login.accepted"):
        address, moment = event.fields.get("address"), parse_time(event.corrected)
        if not address or moment is None:
            continue
        before = [
            i for t, i in failures.get(address, []) if timedelta(0) <= moment - t <= GUESSING_WINDOW
        ]
        if len(before) < GUESSES_BEFORE_SUCCESS:
            continue
        user = event.fields.get("user", "?")
        findings.append(
            Finding(
                "ssh.guessed",
                "A login succeeded after repeated failures from the same address",
                COMPROMISE,
                "high",
                f"{user} from {address}: {len(before)} failures in the 24 hours before",
                [f"account:{user}", f"address:{address}"],
                [{"event": i} for i in [index, *before[-20:]]],  # the login that got in first
                context.events[before[0]].corrected,
                event.corrected,
                uncited=max(0, len(before) - 20),
            )
        )
    return findings


@check(
    "ssh.login",
    "Direct root logins; logins from sources never seen before",
    variants=("root_login", "new_address"),
)
def logins(context: Context) -> list[Finding]:
    accepted = list(context.of("ssh.login.accepted"))
    findings = []
    for index, event in accepted:
        if event.fields.get("user") == "root":
            address = event.fields.get("address", "?")
            findings.append(
                Finding(
                    "ssh.login",
                    "A direct root login over SSH",
                    COMPROMISE,
                    "medium",
                    f"root from {address} ({event.fields.get('method')})",
                    ["account:root", f"address:{address}"],
                    [{"event": index}],
                    event.corrected,
                    event.corrected,
                    variant="root_login",
                )
            )
    if not accepted:
        return findings
    seen = {
        e.fields.get("address")
        for events in context.earlier_events()
        for e in events
        if e.type == "ssh.login.accepted" and not e.own_session
    }
    if not seen:
        return findings  # no earlier login to know "never seen before" from
    new = defaultdict(list)
    for index, event in accepted:
        address = event.fields.get("address")
        if address and address not in seen:
            new[address].append((index, event))
    for address, hits in sorted(new.items()):
        users = sorted({e.fields.get("user", "?") for _, e in hits})
        first, last = span([e for _, e in hits])
        findings.append(
            Finding(
                "ssh.login",
                "Logins from an address never seen before",
                COMPROMISE,
                "medium",
                f"{address}: {len(hits)} login(s) as {', '.join(users)}",
                [f"address:{address}"] + [f"account:{u}" for u in users],
                cite(hits, limit=None)[0],
                first,
                last,
                variant="new_address",
            )
        )
    return findings


# Logins at unusual hours (DESIGN.md §8.3; Phase 3 decision 4): each
# account's usual hours, learned from the host's own history.
HOURS_MIN_DAYS = 21  # history an account needs before its hours are judged
HOURS_MIN_LOGINS = 10
HOURS_MARGIN = 1  # an hour either side of a usual one is usual too (summer time)
HOURS_MIN_DAYS_SEEN = 2  # an hour is usual once logins at it came on two days


def _login_key(event) -> tuple:
    """One login, however many bundles logged it: by the host's own clock,
    which every copy shares (each bundle corrects times by its own measured
    offset, and keeps whichever source's copy it merged)."""
    f = event.fields
    when = (event.time or event.corrected or "")[:19]
    return (when, f.get("user"), f.get("address"), f.get("port"))


def _usual_hours(past: list[datetime]) -> set[int]:
    days_by_hour: dict[int, set] = defaultdict(set)
    for moment in past:
        days_by_hour[moment.hour].add(moment.date())
    seen = [h for h, days in days_by_hour.items() if len(days) >= HOURS_MIN_DAYS_SEEN]
    return {(h + shift) % 24 for h in seen for shift in range(-HOURS_MARGIN, HOURS_MARGIN + 1)}


@check("ssh.login_hours", "Logins at hours unusual for the account")
def login_hours(context: Context) -> list[Finding]:
    """Judged are the logins since the previous collection (all of them on
    a first analysis), each against the account's logins before it, from
    every stored bundle, once each. An hour is usual once logins at it came
    on two separate days. Past runs' own logins don't count (each bundle
    marked its own); the account this run logged in as is not judged
    (scheduled runs log in at any hour)."""
    previous = parse_time(context.previous_time)
    current = []
    for index, event in context.of("ssh.login.accepted"):
        moment = parse_time(event.corrected)
        if event.own_session or moment is None or not event.fields.get("user"):
            continue
        if previous is None or moment > previous:
            current.append((index, event, moment.astimezone(UTC)))
    exempt = {
        e.fields.get("user")
        for e in context.events
        if e.type == "ssh.login.accepted" and e.own_session
    } | ({context.scanner} if context.scanner else set())
    current = [c for c in current if c[1].fields.get("user") not in exempt]
    if not current:
        return []
    every = [e for events in [*context.earlier_events(), context.events] for e in events]
    logins = [e for e in every if e.type == "ssh.login.accepted"]
    own = {_login_key(e) for e in logins if e.own_session}
    history: dict[str, dict[tuple, datetime]] = defaultdict(dict)
    for event in logins:
        key, moment = _login_key(event), parse_time(event.corrected)
        if event.own_session or key in own or moment is None:
            continue
        history[event.fields.get("user")].setdefault(key, moment.astimezone(UTC))
    findings, unjudged = [], set()
    odd: dict[str, list[tuple[int, datetime]]] = defaultdict(list)
    profile: dict[str, tuple[set[int], int, int]] = {}
    for index, event, moment in current:
        user = event.fields["user"]
        key = _login_key(event)
        past = sorted(m for k, m in history.get(user, {}).items() if m < moment and k != key)
        if len(past) < HOURS_MIN_LOGINS or (past[-1] - past[0]) < timedelta(days=HOURS_MIN_DAYS):
            unjudged.add(user)
            continue
        usual = _usual_hours(past)
        if moment.hour not in usual:
            odd[user].append((index, moment))
            profile[user] = (usual, len(past), (past[-1] - past[0]).days)
    for user, hits in sorted(odd.items()):
        usual, count, days = profile[user]
        hours = sorted({m.hour for _, m in hits})
        findings.append(
            Finding(
                "ssh.login_hours",
                "Logins at hours unusual for the account",
                COMPROMISE,
                "low",
                f"{user}: {len(hits)} login(s) at {', '.join(f'{h:02d}:00' for h in hours)} UTC;"
                f" usually {_hour_ranges(usual) or 'no hour yet'} UTC ({count} logins over"
                f" {days} days)",
                [f"account:{user}"],
                # Every one: a whitelist rule about each login must see them all.
                cite(((i, context.events[i]) for i, _ in hits), limit=None)[0],
                hits[0][1].isoformat(),
                hits[-1][1].isoformat(),
            )
        )
    unjudged -= set(odd)
    if unjudged:
        n = len(unjudged)
        context.gaps.append(
            f"login hours not judged for {n} account{'s' if n != 1 else ''}:"
            f" fewer than {HOURS_MIN_LOGINS} logins or {HOURS_MIN_DAYS} days of history"
        )
    return findings


def _hour_ranges(hours: set[int]) -> str:
    """{8, 9, 10, 17} as "08-10, 17"."""
    ranges, run = [], []
    for hour in sorted(hours):
        if run and hour == run[-1] + 1:
            run.append(hour)
        else:
            if run:
                ranges.append(run)
            run = [hour]
    if run:
        ranges.append(run)
    if len(ranges) > 1 and ranges[0][0] == 0 and ranges[-1][-1] == 23:
        ranges[0] = ranges.pop() + ranges[0]  # across midnight
    return ", ".join(f"{r[0]:02d}" if len(r) == 1 else f"{r[0]:02d}-{r[-1]:02d}" for r in ranges)


# Each kind of event: its title, band and the finding's variant.
_SU_AND_PASSWORDS = {
    "su.switch": ("su was used", "info", "su"),
    "su.failed": ("su failed", "low", "su_failed"),
    "account.password_changed": ("A password was changed", "info", "password_changed"),
    "sudo.failed": ("sudo failed (wrong password)", "low", "sudo_failed"),
    "sudo.denied": ("sudo refused a command", "low", "sudo_denied"),
}


@check(
    "account.password",
    "su use, password changes and refused sudo",
    variants=tuple(variant for _, _, variant in _SU_AND_PASSWORDS.values()),
)
def su_and_passwords(context: Context) -> list[Finding]:
    kinds = _SU_AND_PASSWORDS
    groups = defaultdict(list)
    for index, event in context.of(*kinds):
        f = event.fields
        who = f.get("user", "?")
        target = f.get("target") or f.get("runas") or ""
        groups[(event.type, who, target)].append((index, event))
    findings = []
    for (kind, who, target), hits in sorted(groups.items()):
        title, band, variant = kinds[kind]
        first, last = span([e for _, e in hits])
        findings.append(
            Finding(
                "account.password",
                title,
                COMPROMISE,
                band,
                f"{who}{' → ' + target if target else ''}: {len(hits)} time(s)",
                [f"account:{who}"] + ([f"account:{target}"] if target else []),
                cite(hits, look, limit=None)[0],
                first,
                last,
                variant=variant,
            )
        )
    return findings


# --- sshd and PAM configuration ------------------------------------------------------------


# sshd settings by what they govern, for the finding's variant (the rest are "other").
SSHD_KINDS = {
    **dict.fromkeys(
        (
            "authorizedkeysfile", "authorizedkeyscommand", "authorizedkeyscommanduser",
            "authorizedprincipalsfile", "authorizedprincipalscommand", "trustedusercakeys",
        ),
        "keys",
    ),
    **dict.fromkeys(
        (
            "permitrootlogin", "passwordauthentication", "permitemptypasswords",
            "kbdinteractiveauthentication", "challengeresponseauthentication", "usepam",
            "allowusers", "allowgroups", "denyusers", "denygroups",
        ),
        "authentication",
    ),
    **dict.fromkeys(
        ("gatewayports", "permittunnel", "allowtcpforwarding", "allowstreamlocalforwarding"),
        "forwarding",
    ),
}  # fmt: skip


@check(
    "sshd.config",
    "sshd configuration changes",
    needs_baseline=True,
    variants=("keys", "authentication", "forwarding", "other"),
)
def sshd_config(context: Context) -> list[Finding]:
    diff = context.changes("sshd_config")
    uncertain = context.uncertain("sshd_config")
    findings = []
    hows = [("added", diff["added"])]
    if diff["comparable"]:
        hows.append(("removed", diff["removed"]))
    for how, items in hows:
        for key, item in items.items():
            keyword = item.get("keyword", "?")
            where = f" [Match {item['match']}]" if item.get("match") else ""
            findings.append(
                Finding(
                    "sshd.config",
                    f"An sshd setting was {how}",
                    COMPROMISE,
                    "high" if keyword in SENSITIVE_SSHD else "medium",
                    f"{item.get('path')}{where}: {keyword} {item.get('value')}",
                    [f"path:{item.get('path')}"],
                    [context.change_ref("sshd_config", key, how)],
                    new=context.new_since_previous("sshd_config", key),
                    variant=SSHD_KINDS.get(str(keyword).lower(), "other"),
                    uncertain=uncertain,
                )
            )
    for path, found, common in _orders(
        context, "ssh", lambda _, old, now: line_order.sshd_moved(old, now), "sshd_config"
    ):
        for keyword, settings in _sshd_reordered(found).items():
            shown = [
                f"{key} {value}" + (f" [Match {block}]" if block else "")
                for block, key, value in settings
            ]
            findings.append(
                Finding(
                    "sshd.config",
                    "sshd settings are in another order",
                    COMPROMISE,
                    "high" if keyword in SENSITIVE_SSHD else "medium",
                    f"{path}: sshd takes the first value it finds for {keyword}, and these stand"
                    f" elsewhere than at the baseline: {_some(shown)}",
                    [f"path:{path}"],
                    [
                        {"item": ["sshd_config", _sshd_key(path, *setting)]}
                        for setting in settings[:20]
                    ],
                    variant=SSHD_KINDS.get(keyword, "other"),
                    **common,
                )
            )
    return findings


def _sshd_key(path: str, block: str, key: str, value: str) -> str:
    return f"{path}{f' [Match {block}]' if block else ''}: {key} {value}"


def _sshd_reordered(moved: dict[str, list]) -> dict[str, list]:
    """One finding for an Include, or a `Match all`, that was moved past several settings, not
    one for each: the strongest of them."""
    found, includes = {}, {}
    for keyword, settings in moved.items():
        only = all(key in ("include", "match") for _, key, _ in settings)
        (includes if only and keyword != "include" else found)[keyword] = settings
    if includes and "include" not in found:
        first = sorted(includes, key=lambda k: (k not in SENSITIVE_SSHD, k))[0]
        found[first] = includes[first]
    return found


# The system's own stacks a service's file includes (Red Hat's authselect ones, Debian's
# common-*): a new file of only such lines uses the system's usual checks, nothing else.
STOCK_PAM_STACKS = frozenset({
    "password-auth", "system-auth", "postlogin", "smartcard-auth", "fingerprint-auth",
    "common-auth", "common-account", "common-password", "common-session",
    "common-session-noninteractive",
})  # fmt: skip


def includes_only_a_stock_stack(key: str) -> bool:
    """A line of a /etc/pam.d file that only includes one of the system's own stacks:
    `auth include password-auth`, `session substack system-auth`, `@include common-auth`."""
    path, _, line = key.partition(": ")
    if not path.startswith("/etc/pam.d/"):
        return False
    line = line.strip(" \t\n")
    if line.startswith("@include"):
        parts = line.split(None, 1)
        return parts[0] == "@include" and len(parts) == 2 and parts[1] in STOCK_PAM_STACKS
    fields = _pam_fields(key)
    if fields is None:
        return False
    kind, control, rest = fields
    return (
        kind in ("auth", "account", "password", "session")
        and control in ("include", "substack")
        and rest in STOCK_PAM_STACKS
    )


def pam_module(line: str) -> str | None:
    """The module a PAM line loads (`pam_exec.so`), if it loads one."""
    token = pam_module_token(line)
    return token.rsplit("/", 1)[-1] if token is not None else None


def _pam_fields(key: str) -> tuple[str, str, str] | None:
    """(type, control, the rest) of a PAM line keyed "<file>: <line>", split
    as Linux-PAM splits it: on spaces, tabs and newlines; a control in
    brackets ends at its first "]" not escaped, the module may follow at
    once; /etc/pam.conf has a service first. None for an @include line or
    one too short."""
    from checker.snapshot import PAM_SPACE

    path, _, rest = key.partition(": ")
    rest = rest.strip(" \t\n")
    if path == "/etc/pam.conf":
        parts = PAM_SPACE.split(rest, 1)
        rest = parts[1] if len(parts) == 2 else ""
    if not rest or rest.startswith("@"):
        return None
    parts = PAM_SPACE.split(rest.lstrip("-"), 1)
    if len(parts) < 2:
        return None
    kind, rest = parts[0], parts[1].lstrip(" \t\n")
    if rest.startswith("["):
        end = next((i for i in range(1, len(rest)) if rest[i] == "]" and rest[i - 1] != "\\"), None)
        if end is None:
            return None
        return kind, rest[: end + 1], rest[end + 1 :].lstrip(" \t\n")
    parts = PAM_SPACE.split(rest, 1)
    return kind, parts[0], parts[1] if len(parts) == 2 else ""


def pam_module_token(line: str) -> str | None:
    """The module as the line names it: a name, or a path."""
    fields = _pam_fields(line)
    if fields is None or fields[1].lower() in ("include", "substack"):
        return None
    module = _first_field(fields[2])
    return module or None


def _first_field(text: str) -> str:
    from checker.snapshot import PAM_SPACE

    return PAM_SPACE.split(text.strip(" \t\n"), 1)[0] if text.strip(" \t\n") else ""


def pam_include_target(line: str) -> str | None:
    """The file an include, substack or @include line reads, if it does."""
    _, _, rest = line.partition(": ")
    rest = rest.strip(" \t\n")
    if rest.startswith("@include"):
        return _first_field(rest[len("@include") :]) or None
    fields = _pam_fields(line)
    if fields is not None and fields[1].lower() in ("include", "substack"):
        return _first_field(fields[2]) or None
    return None


def _outside_pam_d(target: str) -> str | None:
    """Where an include reads from, when that isn't /etc/pam.d (Linux-PAM
    opens an absolute name as given and puts /etc/pam.d/ before others)."""
    import posixpath

    where = posixpath.normpath("/etc/pam.d/" + target if not target.startswith("/") else target)
    where = re.sub("/+", "/", where)
    return None if where.startswith("/etc/pam.d/") and ".." not in target.split("/") else where


def _outside_module_dirs(token: str) -> str | None:
    """Where a module the line names by path is, when that isn't inside a
    PAM module directory (Linux-PAM puts its own directory before a
    relative name only, so `/tmp/x.so` and `../../../tmp/x.so` load from
    anywhere), else None."""
    import posixpath

    from checker.official import MODULE_PATH

    if "/" not in token:
        return None
    if ".." in token.split("/"):
        return token  # the kernel follows a link before "..": the text can't tell where
    if token.startswith("/"):
        where = re.sub("/+", "/", posixpath.normpath(token))
        return None if MODULE_PATH.fullmatch(where) else where
    return None


DISTRIBUTIONS = {"ubuntu": "Ubuntu", "rocky": "Rocky Linux", "almalinux": "AlmaLinux"}


def official_result(context: Context, path: str, modules: dict) -> dict[str, Any] | None:
    """This file's result from checking it against the distribution's own
    package (checker.official, #189), if it is for this very file (the hash
    it compared is the one collected now)."""
    result = ((context.official or {}).get("files") or {}).get(path)
    if not isinstance(result, dict):
        return None
    item = modules.get(path) or {}
    if item.get("sha256"):
        return result if result.get("sha256") == item["sha256"] else None
    link = item.get("link_target")
    return result if link and result.get("link_target") == link else None


def _distribution(context: Context) -> str:
    system = (context.items("host").get("os") or {}).get("id")
    return (
        DISTRIBUTIONS.get(system, "the distribution")
        if isinstance(system, str)
        else ("the distribution")
    )


def _a(name: str) -> str:
    return ("an " if name[:1] in "AEIOUaeiou" else "a ") + name


# Changes the verifier, which compares content only, can't judge.
NOT_CONTENT = {"mode", "uid", "gid"}
CONTENT = {"sha256", "content_sha256", "size", "inode", "link_target"}


def _unsafe(item: dict) -> str | None:
    """What makes a PAM module dangerous whatever its content (anyone who
    can write it can change what logging in does), or None. Links are left
    out: their own mode is always 0777 and their owner can't change where
    they lead."""
    if item.get("type") == "l":
        return None
    problems = []
    try:
        mode = int(str(item.get("mode")), 8)
    except ValueError:
        mode = None
    if mode is not None and mode & 0o022:
        problems.append("writable by others than root")
    if mode is not None and mode & 0o7000:
        problems.append("setuid, setgid or sticky")
    for field in ("uid", "gid"):
        if isinstance(item.get(field), int) and item[field] != 0:
            problems.append(f"{field} {item[field]}, not root")
    return ", ".join(problems) or None


def _why_not_checked(context: Context, path: str, modules: dict, outcome: str | None) -> str:
    raw = ((context.official or {}).get("files") or {}).get(path)
    if outcome == "absent":
        return "its package has no such file"
    if outcome == "link":
        return "its package has a link there, not a file"
    if outcome == "ghost":
        return "its package lists it as a file made on the server, not one it ships"
    if isinstance(raw, dict) and raw.get("outcome") == "not_checked":
        return str(raw.get("reason") or "not checked")
    if isinstance(raw, dict):
        return "the result was for another copy of the file"
    item = modules.get(path) or {}
    if not item.get("sha256") and not item.get("link_target"):
        return "it has no hash to compare (not a regular file or link, or too large)"
    return "it wasn't among the files checked"


def _pam_module_finding(context, path, how, fields, result, modules) -> Finding | None:
    """The finding for one changed or new PAM module, or None when the
    distribution's own package explains it as an ordinary update (counted
    into one low finding)."""
    distribution = _distribution(context)
    ref = [context.change_ref("pam", path, how)]
    new = context.new_since_previous("pam", path)
    outcome = (result or {}).get("outcome")
    package = f"{(result or {}).get('package')} {(result or {}).get('version')}"
    unsafe = _unsafe(modules.get(path) or {})
    if _held(result):  # (its mode changed only, or the file came back after a check between)
        return _held_finding(context, path, result, ref, unsafe)
    if outcome == "matched" and not unsafe:
        older = result.get("older_than_baseline")
        older_seen = result.get("older_than_seen")
        if older is False and older_seen is False and not result.get("new_package"):
            return None
        if older is True or older_seen is True:
            title, variant = f"PAM was moved back to an older {distribution} package", "downgrade"
            than = (
                f"the baseline's {result.get('baseline_version')}"
                if older is True
                else f"{result.get('newest_seen')}, seen since the baseline"
            )
            why = f"{package}, older than {than}"
        elif result.get("new_package"):
            title, variant = (
                f"A PAM module from {_a(distribution)} package installed since the baseline",
                "new_package",
            )
            why = package
        else:
            title, variant = (
                f"A PAM module from {distribution}'s package, its version not compared",
                "version_unknown",
            )
            why = f"{package}; the baseline's version isn't known, or can't be compared"
        return Finding(
            "pam.changes", title, COMPROMISE, "medium", f"{path}: {why}", [f"path:{path}"],
            ref, new=new, variant=variant,
        )  # fmt: skip
    if outcome == "differs":
        return Finding(
            "pam.changes",
            f"A PAM module differs from {distribution}'s package for the installed version",
            COMPROMISE, "high", f"{path}: not the file in {package}", [f"path:{path}"],
            ref, new=new, variant="differs",
        )  # fmt: skip
    note = ""
    if outcome == "matched":  # the package's own content, in a dangerous state
        note = f" (its content is {distribution}'s, but it is {unsafe})"
    else:
        if unsafe:
            note = f" (it is {unsafe})"
        if context.official is not None and (CONTENT & set(fields or {}) or how == "added"):
            note += (
                f" (not checked against {distribution}'s package: "
                f"{_why_not_checked(context, path, modules, outcome)})"
            )
    if how == "added":
        return Finding(
            "pam.changes", "A new file in a PAM module directory", COMPROMISE, "high",
            path + note, [f"path:{path}"], ref, new=new, uncertain=context.uncertain("pam"),
            variant="added",
        )  # fmt: skip
    return Finding(
        "pam.changes", "A PAM module file changed", COMPROMISE, "high",
        f"{path}: {', '.join(sorted(fields))}{note}", [f"path:{path}"], ref, new=new,
        variant="changed",
    )  # fmt: skip


# The signed package contradicts the server (#216): a different file, no such
# file (the server claims an owner that doesn't ship it), or a link there.
WHAT_THE_PACKAGE_SAYS = {
    "differs": "not the file in {package}",
    "absent": "{package}, which the server says owns it, has no such file",
    "link": "{package} has a link there, not a file",
}


def _unchanged_modules_that_differ(context: Context, reported: set[str]) -> list[Finding]:
    """High findings for modules that aren't their package's file although
    they haven't changed since the baseline, or there is no baseline yet
    (#189, V.7): swapped before the baseline was taken, so only the
    distribution's own package can show it."""
    modules = context.items("pam")
    distribution = _distribution(context)
    found = []
    for path, result in sorted(((context.official or {}).get("files") or {}).items()):
        if not isinstance(result, dict) or result.get("how") != "unchanged" or path in reported:
            continue  # (a module changed in mode only is the change's finding)
        outcome = result.get("outcome")
        if outcome not in WHAT_THE_PACKAGE_SAYS or official_result(context, path, modules) is None:
            continue
        package = f"{result.get('package')} {result.get('version')}"
        says = WHAT_THE_PACKAGE_SAYS[outcome].format(package=package)
        if isinstance(result.get("owner_changed"), dict):
            says += f" ({_owner_change_words(result['owner_changed'])}; checked as the baseline's)"
        if context.since_baseline is not None:
            when = "unchanged since the baseline: it was already so when the baseline was taken"
        elif context.no_baseline == "no baseline yet":
            when = "found at the first check, before any baseline"
        else:
            when = "found without a comparison with the baseline"
        found.append(
            Finding(
                "pam.changes",
                f"A PAM module differs from {distribution}'s package for the installed version",
                COMPROMISE,
                "high",
                f"{path}: {says}; {when}",
                [f"path:{path}"],
                [{"item": ["pam", path]}],
                variant="differs",
            )  # fmt: skip
        )
    return found


def _owner_words(owner: Any) -> str:
    if owner == "several":
        return "more than one package"
    if not isinstance(owner, dict):
        return "no package"
    arch = owner.get("arch")
    return f"{owner.get('package')}{':' + arch if arch else ''}"


def _owner_change_words(change: dict) -> str:
    return (
        f"the package records name {_owner_words(change.get('now'))} as its owner,"
        f" not {_owner_words(change.get('baseline'))} as at the baseline"
    )


def _held(result: Any) -> bool:
    """A result #217 reports in its own right: an owner change, or a file
    an earlier check found wasn't its package's that this one doesn't show
    again (a mismatch now is `differs` as ever)."""
    return (
        isinstance(result, dict)
        and result.get("outcome") not in WHAT_THE_PACKAGE_SAYS
        and (isinstance(result.get("owner_changed"), dict) or result.get("reported_before") is True)
    )


def _held_finding(context: Context, path: str, result: dict, ref: list, unsafe=None) -> Finding:
    """An owner change is held to the baseline's owner: medium, high once
    the file was reported (or when it is dangerous whatever its content); a
    file reported before and not shown again, high (`differs`), until a
    check finds it is its package's own."""
    distribution = _distribution(context)
    change = result.get("owner_changed") if isinstance(result.get("owner_changed"), dict) else None
    before = result.get("reported_before") is True
    outcome = result.get("outcome")
    whose = "the baseline's owner" if change else "its package"
    if outcome == "matched":
        checked = f"it is the file in {whose} {result.get('package')} {result.get('version')}"
    elif outcome == "ghost":
        checked = f"{whose} lists it as a file made on the server"
    else:
        checked = f"not checked against {whose}: {result.get('reason')}"
    parts = [_owner_change_words(change)] if change else []
    parts.append(checked)
    if before:
        parts.append(f"an earlier check found it wasn't the file in {distribution}'s package")
    if unsafe:
        parts.append(f"it is {unsafe}")
    if change:
        title, variant = (
            "A PAM module's owning package changed, its content didn't",
            "owner_changed",
        )
        new = result.get("new_owner_change") is not False
    else:
        title = f"A PAM module found to differ from {distribution}'s package, not checked again"
        variant, new = "differs", False
    return Finding(
        "pam.changes",
        title,
        COMPROMISE,
        "high" if before or unsafe else "medium",
        f"{path}: " + "; ".join(parts),
        [f"path:{path}"],
        ref,
        new=new or result.get("no_longer_shown") is True,
        variant=variant,
    )


def _owner_changes(context: Context, reported: set[str]) -> list[Finding]:
    """Unchanged modules #217 reports (`_held`): how root would hide a module
    swapped before the baseline. Changed ones are reported by the change's
    finding, which says the same (`_pam_module_finding`)."""
    modules = context.items("pam")
    found = []
    for path, result in sorted(((context.official or {}).get("files") or {}).items()):
        if not isinstance(result, dict) or result.get("how") != "unchanged" or path in reported:
            continue
        if _held(result) and official_result(context, path, modules) is not None:
            found.append(_held_finding(context, path, result, [{"item": ["pam", path]}]))
    return found


# What the collector says when the owner list is incomplete for reasons honest
# servers have too (collector.OUT_OF_TIME, collector.NO_PACKAGE_RECORDS).
HONEST_GAPS = (
    "the package records couldn't be read in the time allowed",
    "no dpkg, rpm or pacman records were found",
    "no dpkg or rpm records were found",  # collectors before pacman's
)
# Older collectors' words for the same gap, so an upgrade doesn't make it look new.
SAME_GAP = {"no dpkg or rpm records were found": "no dpkg, rpm or pacman records were found"}
PACKAGES_CUT = "the package list wasn't collected whole"  # checker.official's reason


def _packages_unread(context: Context) -> list[Finding]:
    """Modules left unchecked because the package list wasn't collected
    whole (#224): low when the time allowed ran out, else medium (a list
    padded past its limit would leave every module so)."""
    files = ((context.official or {}).get("files") or {}).values()
    count = sum(1 for r in files if isinstance(r, dict) and r.get("reason") == PACKAGES_CUT)
    if not count:
        return []

    def gaps_of(snapshot) -> list[str]:
        section = snapshot.sections.get("packages") if snapshot is not None else None
        return [str(g) for g in (section.gaps if section is not None else [])]

    gaps = gaps_of(context.snapshot)
    # Low only for a timeout the baseline had too (root can bring one on).
    earlier = gaps_of(context.baseline_snapshot)
    timed_out = (
        bool(gaps)
        and all("time" in g for g in gaps)
        and any("time" in g for g in earlier)
        and context.baseline_snapshot is not context.snapshot
    )
    return [
        Finding(
            "pam.changes",
            "The server's package list wasn't collected whole, so PAM modules weren't checked",
            COMPROMISE,
            "low" if timed_out else "medium",
            f"{count} PAM module file(s) not checked: "
            + ("; ".join(gaps[:3]) or "no reason given"),
            [],
            [],
            variant="packages_unread",
        )
    ]


# A package manager's file mid-update (dpkg's .dpkg-new, rpm's ";1a2b3c4d"):
# no package lists it, and PAM loads it only if a line names it.
UPDATE_TEMPORARY = re.compile(r"(?:\.dpkg-(?:new|tmp|dist|old)|;[0-9a-f]{8})\Z")


def _modules_elsewhere(context: Context) -> list[Finding]:
    """PAM loading modules the module directories' listing doesn't hold
    (#226), so they are never checked: a line naming a module by a path
    outside them, an include of a file outside /etc/pam.d, a module that is
    a link out of them (medium), and a module directory that leads
    somewhere else."""
    from checker.official import MODULE_PATH

    found = []
    for key, item in sorted(context.items("pam_rules").items()):
        token = pam_module_token(key)
        where = _outside_module_dirs(token) if token else None
        if where is None:
            continue
        found.append(
            Finding(
                "pam.changes",
                "A PAM line loads a module from outside the module directories",
                COMPROMISE,
                "high",
                f"{key} (loads {where}, which isn't checked)",
                [f"path:{item.get('path')}", f"module:{where}"],
                [{"item": ["pam_rules", key]}],
                variant="elsewhere",
            )  # fmt: skip
        )
    # An include reading a file outside /etc/pam.d by its path: unusual, and unless it's in a
    # vendor folder Linux-PAM reads (collected), its file isn't collected either.
    for key, item in sorted(context.items("pam_rules").items()):
        target = pam_include_target(key)
        where = _outside_pam_d(target) if target else None
        if where is None:
            continue
        found.append(
            Finding(
                "pam.changes",
                "A PAM line includes a file from outside /etc/pam.d",
                COMPROMISE,
                "high",
                f"{key} (reads {where}"
                + (
                    ")"
                    if where.startswith(tuple(d + "/" for d in PAM_VENDOR_DIRS))
                    else ", which isn't collected)"
                ),
                [f"path:{item.get('path')}"],
                [{"item": ["pam_rules", key]}],
                variant="elsewhere",
            )  # fmt: skip
        )
    for path, item in sorted(context.items("pam").items()):
        target = item.get("link_target")
        if (
            item.get("type") != "l"
            or not isinstance(target, str)
            or not MODULE_PATH.fullmatch(path)
        ):
            continue
        import posixpath

        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
        if MODULE_PATH.fullmatch(resolved) and ".." not in target.split("/"):
            continue
        # Some vendors' installers link a module to their own folder: medium.
        found.append(
            Finding(
                "pam.changes",
                "A PAM module that is a link out of the module directories",
                COMPROMISE,
                "medium",
                f"{path} -> {target}: the module there isn't checked",
                [f"path:{path}"],
                [{"item": ["pam", path]}],
                variant="elsewhere",
            )  # fmt: skip
        )
    elsewhere = context.snapshot.live.get("pam_dirs_elsewhere")
    for directory, target in sorted((elsewhere if isinstance(elsewhere, dict) else {}).items()):
        found.append(
            Finding(
                "pam.changes",
                "A PAM module directory leads somewhere else",
                COMPROMISE,
                "high",
                f"{directory} -> {target}: the modules there aren't checked",
                [f"path:{directory}"],
                [],
                variant="elsewhere",
            )  # fmt: skip
        )
    return found


def _unhashed_modules(context: Context, reported: set[str]) -> list[Finding]:
    """Files in a PAM module directory that couldn't be checked against a
    package, said in their own right: a regular file the collector didn't
    hash (larger than its limit, refused, unreadable; distribution modules
    are far below the limit: high, out of time only medium), a device file
    there (one can be mapped like a module: high), and a directory listing
    cut short or not entered all the way down (medium)."""
    from checker.official import MODULE_PATH

    found = []
    section = context.snapshot.sections.get("pam")
    for gap in section.gaps if section is not None else []:
        if str(gap).startswith("walk of "):
            found.append(
                Finding(
                    "pam.changes",
                    "A PAM module directory wasn't listed whole",
                    COMPROMISE,
                    "medium",
                    str(gap),
                    [],
                    [],
                    variant="unhashed",
                )  # fmt: skip
            )
    for path, item in sorted(context.items("pam").items()):
        if path in reported or not MODULE_PATH.fullmatch(path):
            continue
        if item.get("type") in ("b", "c"):
            found.append(
                Finding(
                    "pam.changes",
                    "A device file in a PAM module directory",
                    COMPROMISE,
                    "high",
                    f"{path}: device {item.get('device')}",
                    [f"path:{path}"],
                    [{"item": ["pam", path]}],
                    variant="unhashed",
                )  # fmt: skip
            )
            continue
        if item.get("type") != "-" or item.get("sha256"):
            continue
        why = str(item.get("hash_skipped") or "no hash was sent")
        found.append(
            Finding(
                "pam.changes",
                "A file in a PAM module directory that couldn't be checked",
                COMPROMISE,
                "medium" if why == "time limit" else "high",
                f"{path}: {why}" + (f" ({item['size']} bytes)" if item.get("size") else ""),
                [f"path:{path}"],
                [{"item": ["pam", path]}],
                variant="unhashed",
            )
        )
    return found


def _pam_owner_records(context: Context, reported: set[str]) -> list[Finding]:
    """What the server's owner records leave out or can't vouch for:
    - a list cut at its limit, which no real system reaches (a few hundred
      PAM module files): high, since the modules past it can't be checked;
    - a list left incomplete by records that couldn't be read: medium;
    - a PAM module no package lists, in a complete owner list, or listed only
      under names dpkg and rpm never make: high, even when the scan for
      unowned files didn't send it (its own limit can be filled);
    - an unchanged module whose package isn't installed once, or isn't in
      the distribution's signed lists (a vendor's package, or a made-up one):
      medium (`owner_unverified`), high when more packages list it than the
      collector sends."""
    from checker.official import MODULE_PATH

    owners = context.snapshot.live.get("pam_owners")
    if not isinstance(owners, dict):
        return []
    distribution = _distribution(context)
    found = []
    if owners.get("cut") == "limit":
        found.append(
            Finding(
                "pam.changes",
                "More PAM module files than any system has: not all their owners were recorded",
                COMPROMISE,
                "high",
                f"{len(owners.get('owners') or {})} owner records sent, the collector's limit",
                [],
                [],
                variant="owners_cut",
            )  # fmt: skip
        )
    elif owners.get("complete") is not True:
        # (Out of time, a list unreadable, a record dropped: the owner-less
        # check below can't run, so this is said in its own right. Out of
        # time, or no package manager at all, happens on honest servers: low.)
        problems = [str(p) for p in owners.get("problems") or []]
        # Low only when the baseline had the same gap: root can bring on a
        # timeout by padding the records, so one that is new stays medium.
        before = (
            (context.baseline_snapshot.live.get("pam_owners") or {}).get("problems") or []
            if context.baseline_snapshot is not None
            else []
        )
        honest = (
            bool(problems)
            and all(p in HONEST_GAPS for p in problems)
            and {SAME_GAP.get(p, p) for p in problems}
            <= {SAME_GAP.get(str(p), str(p)) for p in before}
        )
        found.append(
            Finding(
                "pam.changes",
                "The server's package records couldn't all be read",
                COMPROMISE,
                "low" if honest else "medium",
                "; ".join(problems)
                or "the owner list is incomplete, and the collector didn't say why",
                [],
                [],
                variant="owners_unread",
            )  # fmt: skip
        )
    listed = owners.get("owners") or {}
    complete = owners.get("complete") is True
    loaded = {pam_module(key) for key in context.items("pam_rules")}
    unowned = context.items("unowned_executables")
    for path, item in sorted(context.items("pam").items()):
        # Any name: PAM loads a module by its path, whatever it ends in.
        if path in unowned:
            continue
        # Regular files: the scan for unowned files looks at those only, so a
        # link (an agent's installer may make one) isn't reported this way.
        if not MODULE_PATH.fullmatch(path) or not item.get("sha256") or item.get("type") == "l":
            continue
        record = listed.get(path)
        # Softer only while no PAM line loads it: a line can name any file.
        if (
            UPDATE_TEMPORARY.search(path)
            and record is None
            and complete
            and path.rsplit("/", 1)[-1] not in loaded
        ):
            found.append(
                Finding(
                    "pam.changes",
                    "A package manager's temporary file in a PAM module directory",
                    COMPROMISE,
                    "medium",
                    f"{path}: no package lists it (an update was running, or a file named so)",
                    [f"path:{path}"],
                    [{"item": ["pam", path]}],
                )  # fmt: skip
            )
            continue
        if isinstance(record, dict) and record.get("odd"):
            why = "its package records name it only with names dpkg and rpm never make"
        elif record is None and complete:
            why = "no package lists it"
        else:
            continue
        found.append(
            Finding(
                "pam.changes",
                "A PAM module that no package installed",
                COMPROMISE,
                "high",
                f"{path}: {why}",
                [f"path:{path}"],
                [{"item": ["pam", path]}],
            )  # fmt: skip
        )
    modules = context.items("pam")
    groups: dict[tuple, list[str]] = {}
    for path, result in sorted(((context.official or {}).get("files") or {}).items()):
        if (
            not isinstance(result, dict)
            or result.get("how") != "unchanged"
            or path in reported
            or result.get("unverified") not in ("package", "version")
            or _held(result)
            or result.get("outcome") != "not_checked"
            or official_result(context, path, modules) is None
        ):
            continue
        key = (
            result["unverified"],
            str(result.get("package") or "several packages"),
            str(result.get("version") or ""),
            str(result.get("reason") or "not checked"),
            result.get("claims_cut") is True,
        )
        groups.setdefault(key, []).append(path)
    # One finding per package: one package ships many modules.
    for (kind, package, version, why, cut), paths in sorted(groups.items()):
        if cut:
            why += "; more packages list it than the collector sends"
        shown = ", ".join(paths[:5]) + (f" and {len(paths) - 5} more" if len(paths) > 5 else "")
        if kind == "package":
            title = (
                f"PAM modules whose package isn't one of {distribution}'s signed packages,"
                " or isn't installed"
            )
            band, variant = ("high" if cut else "medium"), "owner_unverified"
        else:
            title = f"PAM modules from {_a(distribution)} package version that couldn't be checked"
            band, variant = "low", "version_unverified"
        found.append(
            Finding(
                "pam.changes",
                title,
                COMPROMISE,
                band,
                f"{package} {version}".strip() + f": {why}: {len(paths)} file(s): {shown}",
                [f"path:{p}" for p in paths],
                [{"item": ["pam", p]} for p in paths],
                variant=variant,
            )  # fmt: skip
        )
    return found


# Services whose /etc/pam.d file a package may point through /etc/alternatives (Rocky's MTAs:
# smtp -> /etc/alternatives/mta-pam -> /etc/pam.d/smtp.postfix), and file endings that are an
# update's leftovers, never a package's own file.
ALTERNATIVE_SERVICES = frozenset({"smtp"})
LEFTOVER_SUFFIXES = frozenset(
    {"rpmsave", "rpmnew", "rpmorig", "dpkg-old", "dpkg-dist", "dpkg-new", "dpkg-bak", "pacnew",
     "pacsave", "pacorig", "bak", "orig", "old", "save"}
)  # fmt: skip


def _leads(item: dict[str, Any] | None) -> str | None:
    """Where a /etc/pam.d link really leads: the end of its chain as collected (`resolved`), or
    its own target made absolute (a collection that didn't say)."""
    if not isinstance(item, dict) or item.get("type") != "l":
        return None
    resolved, target = item.get("resolved"), item.get("link_target")
    if isinstance(resolved, str) and resolved:
        return resolved
    if isinstance(target, str) and target:
        return posixpath.normpath(posixpath.join("/etc/pam.d", target))
    return None


PAM_VENDOR_DIRS = ("/usr/lib/pam.d", "/usr/etc/pam.d")  # where PAM looks after /etc/pam.d
PAM_SERVICE_DIRS = ("/etc/pam.d", *PAM_VENDOR_DIRS)


def _service_name(path: str) -> str | None:
    """The service a file in a PAM service folder (/etc/pam.d, or a vendor folder Linux-PAM
    reads after it) is for; None for another path."""
    for folder in PAM_SERVICE_DIRS:
        if path.startswith(folder + "/") and "/" not in path[len(folder) + 1 :]:
            return path[len(folder) + 1 :]
    return None


def _pam_service_links(context: Context, explained: list) -> list[Finding]:
    """A /etc/pam.d entry whose stack changed though no line did (lines are kept under the file
    they're in): added as a link (medium), an existing one now leading to another file (high: as
    an added line, it can let anyone in), a link removed (medium: the service falls back to
    /etc/pam.d/other). By where each link really leads, not its text. Not reported: authselect's
    own links to its same-named files (/etc/pam.d/system-auth to /etc/authselect/system-auth,
    as a routine update adds them). A mail server's link through /etc/alternatives to its own
    package file for that service (smtp to smtp.postfix) is low when added, medium when switched.
    One an update's signed package added goes to `explained`, for the update's finding (John,
    2026-12-31: systemd 263's systemd-ptybroker-shell, on Arch)."""
    from checker.authselect import GENERATED_DIR, PAM_FILES
    from checker.official import raw_hash

    diff = context.changes("pam")
    if diff is None:
        return []
    items = context.items("pam")

    def own(name: str, leads: str | None) -> bool:  # authselect's link for that name
        return name in PAM_FILES and leads == GENERATED_DIR + name

    def alternative(name: str, item: dict, leads: str | None) -> bool:
        """A mail server's link through the alternatives to its own file for the service."""
        target = item.get("link_target")
        suffix = leads[len(f"/etc/pam.d/{name}.") :] if isinstance(leads, str) else ""
        return (
            name in ALTERNATIVE_SERVICES
            and isinstance(target, str)
            and target.startswith("/etc/alternatives/")
            and isinstance(leads, str)
            and leads.startswith(f"/etc/pam.d/{name}.")
            and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", suffix) is not None
            and suffix not in LEFTOVER_SUFFIXES
        )

    def among_them(path: str, item: dict, leads: str) -> bool:
        """It leads straight to a file in PAM's own folders, read whole, that is as it was at the
        baseline or that the update explains too."""
        target = posixpath.join(posixpath.dirname(path), str(item.get("link_target")))
        there = items.get(leads) or {}
        if leads != posixpath.normpath(target) or not _service_name(leads):
            return False
        if raw_hash(there)[0] is None:
            return False
        if leads in (diff.get("added") or {}):
            return explains(config_result(context, "pam", leads), "added")
        fields = set((diff.get("changed") or {}).get(leads) or {})
        return fields <= DATES or explains(config_result(context, "pam", leads), "changed")

    findings = []

    def report(path: str, how: str, title: str, band: str, item: dict, leads: str | None):
        target = item.get("link_target")
        where = f"{path} -> {target}" if target else path
        if leads and leads != target:
            where += f" (leads to {leads})"
        findings.append(
            Finding(
                "pam.changes",
                title,
                COMPROMISE,
                band,
                where,
                [f"path:{path}"] + ([f"path:{leads}"] if leads else []),
                [context.change_ref("pam", path, how)],
                new=context.new_since_previous("pam", path),
                uncertain=context.uncertain("pam"),
                variant="service_link",
            )
        )

    for path in diff.get("added") or {}:
        name = _service_name(path)
        leads = _leads(items.get(path))
        if name is None or leads is None or own(name, leads):
            continue
        result = config_result(context, "pam", path)
        if explains(result, "added") and among_them(path, items[path], leads):
            explained.append(("pam", path, "added", path, result))
            continue
        band = "low" if alternative(name, items[path], leads) else "medium"
        report(path, "added", "A PAM service file was added as a link", band, items[path], leads)
    for path, fields in (diff.get("changed") or {}).items():
        name = _service_name(path)
        item = items.get(path) or {}
        leads = _leads(item)
        if name is None or leads is None:
            continue
        fields = fields or {}
        then = dict(item, **{k: v[0] for k, v in fields.items() if isinstance(v, list | tuple)})
        before = _leads(then)
        if then.get("type") == "l" and not (then.get("resolved") and item.get("resolved")):
            # A collection that didn't say where its links end: their own targets compared.
            before = _leads({k: v for k, v in then.items() if k != "resolved"})
            leads = _leads({k: v for k, v in item.items() if k != "resolved"})
        if before == leads:
            continue  # the same place: re-made, or its target spelled another way
        if before is None and own(name, leads):
            continue  # authselect made the file one of its links (authselect select)
        switched = (
            before is not None
            and alternative(name, then, before)
            and alternative(name, item, leads)
        )
        report(path, "changed", "A PAM service file now leads to another file's login rules",
               "medium" if switched else "high", item, leads)  # fmt: skip
    if diff.get("comparable"):
        for path, then in (diff.get("removed") or {}).items():
            before = _leads(then)
            name = _service_name(path)
            if name is not None and before is not None:
                # A mail server removed: its alternatives link and its file went together.
                gone = alternative(name, then, before) and before not in items
                report(path, "removed", "A PAM service link was removed (the service now uses "
                       "its vendor file, or /etc/pam.d/other)", "low" if gone else "medium", then,
                       before)  # fmt: skip
    return findings


def _authselect_changes(context: Context) -> list[Finding]:
    """authselect's profile or features changed since the baseline (#250): how logins are
    checked changed (a feature can turn off faillock or turn on a weaker method), and the
    generated PAM files are judged by the baseline's features, so this is its own finding."""
    diff = context.changes("authselect")
    if diff is None or not any(diff.get(k) for k in ("added", "removed", "changed")):
        return []
    then = (context.baseline_snapshot.sections.get("authselect") if context.baseline_snapshot
            else None)  # fmt: skip
    if then is not None and any("older collector" in g for g in then.gaps):
        return []  # the baseline's collector never looked: absent then says nothing
    before = (then.items.get("config") if then is not None else None) or {}
    now = context.items("authselect").get("config") or {}
    parts = []
    if before.get("profile") != now.get("profile"):
        parts.append(
            f"profile {before.get('profile') or '(none)'} -> {now.get('profile') or '(none)'}"
        )
    gone = sorted(set(before.get("features") or []) - set(now.get("features") or []))
    came = sorted(set(now.get("features") or []) - set(before.get("features") or []))
    if came:
        parts.append("features added: " + ", ".join(came))
    if gone:
        parts.append("features removed: " + ", ".join(gone))
    how = "added" if diff.get("added") else "removed" if diff.get("removed") else "changed"
    return [
        Finding(
            "pam.changes",
            "authselect's profile or features changed",
            COMPROMISE,
            "medium",
            "/etc/authselect/authselect.conf: " + ("; ".join(parts) or "changed"),
            ["path:/etc/authselect/authselect.conf"],
            [context.change_ref("authselect", "config", how)],
            new=context.new_since_previous("authselect", "config"),
            uncertain=context.uncertain("authselect"),
            variant="authselect_config",
        )
    ]


def _pam_modules_updated(context: Context, explained: list) -> Finding:
    """One low finding for every module the distribution's own packages
    explain: an ordinary update, not one strong sign per file."""
    distribution = _distribution(context)

    def words(r):
        before, now = r.get("baseline_version"), r.get("version")
        if before == now:
            return f"{r.get('package')} {now} (the same version, its files replaced)"
        return f"{r.get('package')} {before} -> {now}"

    packages = sorted({words(r) for _, _, r in explained})
    return Finding(
        "pam.changes",
        f"PAM modules updated by {distribution}'s own packages",
        COMPROMISE,
        "low",
        f"{len(explained)} file(s), each the same as in the signed package: {', '.join(packages)}",
        [f"path:{path}" for path, _, _ in explained],
        [context.change_ref("pam", path, how) for path, how, _ in explained],
        new=any(context.new_since_previous("pam", path) for path, _, _ in explained),
        variant="official_update",
    )


# The collector's reasons, in words.
_REFUSED_WORDS = {
    "network_filesystem": "on a network file system",
    "automount": "on an automounted file system",
    "too many symbolic links": "a link that loops",
    "not a regular file": "not a regular file (a pipe or a device, say)",
}


def _pam_unexamined(context: Context) -> list[Finding]:
    """/etc/pam.d, or a service's file in it (or what its link leads to), that the collector
    couldn't read whole: a link it wouldn't follow (one that loops, or into a network or
    automounted file system), a hard-linked file, a pipe or a device, a listing cut short. The
    login rules PAM reads there can't be seen, in any collection. The folder: high, every
    service's rules; one file: medium. Only a whitelist rule naming it hides it."""
    refused = context.snapshot.live.get("pam_unexamined")
    if not isinstance(refused, dict):
        return []
    findings = []
    for path, reason in sorted(refused.items()):
        if not isinstance(path, str):
            continue
        whole = path in PAM_SERVICE_DIRS
        reason = str(reason or "")
        words = _REFUSED_WORDS.get(reason, reason)
        findings.append(
            Finding(
                "pam.changes",
                "The PAM folder couldn't be read whole" if whole
                else "A PAM service file couldn't be read",
                COMPROMISE,
                "high" if whole else "medium",
                f"{path}: {words}" if words else path,
                [f"path:{path}"],
                [],
                variant="unexamined",
            )
        )  # fmt: skip
    return findings


def _pam_first_looked(context: Context) -> list[Finding]:
    """PAM files in a folder only one of the baseline and this collection looked in
    (/usr/lib/pam.d before snapshot 24, or after a collector rolled back): named, not judged
    against a baseline that never saw them (informational), and a coverage gap until a new
    baseline looks there too (John, 2026-11-29: no stand-in baseline)."""
    first: set[str] = set()
    gone: set[str] = set()
    for section in ("pam", "pam_rules"):
        diff = context.changes(section) or {}
        first.update(diff.get("first_looked") or [])
        gone.update(diff.get("no_longer_looked") or [])
    if context.snapshot.live.get("pam_ostree_skip"):
        context.gaps.append(
            "/usr/etc/pam.d not read: the server says it is an ostree system, which keeps /etc's"
            " defaults there (a file /run/ostree-booted says so, which root can make)"
        )
    if first:
        context.gaps.append(
            "PAM's vendor folders (/usr/lib/pam.d, /usr/etc/pam.d) aren't compared until a new"
            " baseline: the baseline's collector didn't look there"
        )
    if gone:
        context.gaps.append(
            "PAM's vendor folders (/usr/lib/pam.d, /usr/etc/pam.d) weren't looked in: this"
            " collection's collector is older than the baseline's"
        )
    findings = []
    for paths, title in (
        (sorted(first), "PAM files looked at for the first time (the baseline's collector "
                        "didn't look there)"),
        (sorted(gone), "PAM files no longer looked at (this collection's collector doesn't look "
                       "there; the baseline's did)"),
    ):  # fmt: skip
        if not paths:
            continue
        findings.append(
            Finding(
                "pam.changes",
                title,
                COMPROMISE,
                "info",
                f"{len(paths)} file(s): {', '.join(paths[:8])}" + (" …" if len(paths) > 8 else ""),
                [f"path:{p}" for p in paths[:20]],
                [{"item": ["pam", p]} for p in paths[:20]],
                variant="first_look",
            )
        )
    return findings


def _include_only_files(context: Context, rules: dict, diff: dict) -> dict[str, list[str]]:
    """Files in /etc/pam.d new since the baseline (the file added, every line of it added, none
    removed, the comparisons read whole) whose every line only includes one of the system's
    own stacks, as a vendor package's service file does (PGDG's /etc/pam.d/postgresql: John,
    2026-11-29): one medium finding each, not a high per line. Medium, not lower: the service
    took whatever applied to it before (/etc/pam.d/other, which may refuse everyone).

    Only a stack whose own file is where Linux-PAM reads it now (/etc/pam.d, then its vendor
    folders), with lines (#284's review). Never a file over a service's vendor file, which had
    rules of its own. Never /etc/pam.d/other,
    which every service without its own file takes. And never a file whose package explains
    it (an update, or a package new since the baseline): that verdict is the package's."""
    if not diff.get("comparable"):
        return {}
    files = context.changes("pam")
    if not files or not files.get("comparable"):
        return {}
    files_added = files.get("added") or {}
    removed_paths = {item.get("path") for item in (diff.get("removed") or {}).values()}
    by_path: dict[str, list[str]] = {}
    for key, item in rules.items():
        path = item.get("path")
        if isinstance(path, str):
            by_path.setdefault(path, []).append(key)
    added = diff.get("added") or {}
    # A stack is here when Linux-PAM finds it where it looks, /etc/pam.d first, then its
    # vendor folders (now collected): a file, or a link (authselect's lead to /etc/authselect),
    # its lines read under the file it really is.
    entries = context.items("pam")
    stacks_here = set()
    for name in STOCK_PAM_STACKS:
        for folder in ("/etc/pam.d", *PAM_VENDOR_DIRS):
            entry = entries.get(f"{folder}/{name}")
            if entry is None:
                continue
            where = _leads(entry) or f"{folder}/{name}"
            if by_path.get(where) or by_path.get(f"{folder}/{name}"):
                stacks_here.add(name)
            break  # the first folder that has it is the one PAM reads
    found = {}
    for path, keys in by_path.items():
        if (
            not path.startswith("/etc/pam.d/")
            or path == "/etc/pam.d/other"
            # It overrides the service's vendor file: that had rules of its own.
            or any(f"{d}/{path.rsplit('/', 1)[-1]}" in entries for d in PAM_VENDOR_DIRS)
            or path not in files_added
            or path in removed_paths
            or not all(key in added for key in keys)
            or not all(includes_only_a_stock_stack(key) for key in keys)
            or not all(key.rsplit(" ", 1)[-1] in stacks_here for key in keys)
        ):
            continue
        result = config_result(context, "pam", path)
        if explains(result, (result or {}).get("how") or "added") or from_new_package(result):
            continue  # the package's own file: its verdict stands
        found[path] = sorted(keys)
    return found


PAM_MODULE = re.compile(r"/lib[^/]*/(?:[^/]+/)?security/")


def _pam_writable(context: Context) -> list[Finding]:
    """A file of PAM's lines, or a folder of them, that others than root can write: they can
    change who gets in. In every collection, baseline or not."""
    findings = []
    live = context.snapshot.live
    lists = set(live.get("pam_access_lists") or [])
    files = {
        path: item | ({"access_list": True} if path in lists else {})
        for path, item in context.items("pam").items()
        # A module is _unsafe's; a link's own mode is always 0777.
        if item.get("record") != "module_file"
        and not PAM_MODULE.search(path)
        and item.get("type") != "l"
    }
    folders = live.get("pam_folders") or {}
    before = (context.previous_snapshot.live.get("pam_folders") or {}
              if context.previous_snapshot else {})  # fmt: skip
    for path, item in sorted((files | folders).items()):
        why = _others_can_write(item)
        new = (
            before.get(path) != item if path in folders
            else context.new_since_previous("pam", path)
        )  # fmt: skip
        if why:
            findings.append(
                Finding(
                    "pam.changes",
                    "Others than root can change PAM's settings",
                    COMPROMISE,
                    "high",
                    f"{path}: {why}",
                    [f"path:{path}"],
                    [] if path in folders else [{"item": ["pam", path]}],
                    new=new,
                    variant="writable",
                )
            )
    return findings


def _others_can_write(item: dict) -> str | None:
    try:
        mode = int(str(item.get("mode")), 8)
    except ValueError:
        return None
    uid, gid = item.get("uid"), item.get("gid")
    if isinstance(uid, int) and uid != 0:
        return f"it belongs to UID {uid}"  # who can give itself the right to write
    if mode & 0o002:
        return f"anyone can write it (mode {mode & 0o7777:04o})"
    if mode & 0o020 and item.get("access_list") is True:
        # The group's bits are then what the list allows at most, for whom it names.
        return f"an access list can let others write it (mode {mode & 0o7777:04o})"
    if mode & 0o020 and isinstance(gid, int) and gid != 0:
        return f"group {gid} can write it (mode {mode & 0o7777:04o})"
    return None


def _root_with_mode(item: dict | None) -> bool:
    """The PAM file as collected now has a mode and is root's: a package match is only enough
    to lower a pam_exec line with both known (a changed file's own check compares the mode
    only when one was collected; #431's review)."""
    return (
        isinstance(item, dict)
        and isinstance(item.get("mode"), str)
        and all(item.get(f) == 0 for f in ("uid", "gid"))
    )


@check(
    "pam.changes",
    "PAM: pam_exec lines, configuration changes, unknown modules",
    variants=(
        "official_update",
        VARIANT,
        NEW_VARIANT,
        "authselect_config",
        "service_link",
        "unexamined",
        "downgrade",
        "new_package",
        "version_unknown",
        "differs",
        "owner_changed",
        "owners_cut",
        "owners_unread",
        "owner_unverified",
        "version_unverified",
        "packages_unread",
        "unhashed",
        "elsewhere",
        "added",
        "changed",
        "include_only",
        "first_look",
        "package_exec",
        "order",
        "writable",
    ),  # fmt: skip
)
def pam_changes(context: Context) -> list[Finding]:
    findings = _pam_unexamined(context) + _pam_first_looked(context)
    rules = context.items("pam_rules")
    diff = context.changes("pam_rules")
    added = diff["added"] if diff else {}
    for key, item in rules.items():
        if pam_module(key) == "pam_exec.so" and key not in added:
            # In its package's own file, the same as in the signed package: information, the
            # line and what it runs as the package ships them (Omarchy's login files run
            # programs; John, 2026-12-18). The program it runs isn't checked here: package.changed
            # and files.unowned cover it, from the package records on the server.
            path = item.get("path") if isinstance(item.get("path"), str) else None
            result = config_result(context, "pam", path) if path else None
            if package_own(result) and _root_with_mode(context.items("pam").get(path)):
                findings.append(
                    Finding(
                        "pam.changes",
                        "PAM runs a program (pam_exec), as its package ships it",
                        COMPROMISE,
                        "info",
                        f"{key} (from {result.get('package') or 'its package'}, the same as in "
                        "the signed package)",
                        [f"path:{path}"],
                        [{"item": ["pam_rules", key]}],
                        variant="package_exec",
                    )
                )
                continue
            findings.append(
                Finding(
                    "pam.changes",
                    "PAM runs a program (pam_exec)",
                    COMPROMISE,
                    "medium",
                    key,
                    [f"path:{item.get('path')}"],
                    [{"item": ["pam_rules", key]}],
                )
            )
    if diff is not None:
        uncertain = context.uncertain("pam_rules")
        hows = [("added", diff["added"])]
        if diff["comparable"]:
            hows.append(("removed", diff["removed"]))
        lines_explained: list[tuple[str, str, str, str, dict]] = []
        lines_new: list[tuple[str, str, str, str, dict]] = []
        include_only = _include_only_files(context, rules, diff)
        for path in sorted(include_only):
            keys = include_only[path]
            stacks = sorted({key.rsplit(" ", 1)[-1] for key in keys})
            findings.append(
                Finding(
                    "pam.changes",
                    "A new PAM file that only uses the system's usual login checks",
                    COMPROMISE,
                    "medium",
                    f"{path}: {len(keys)} line(s), each including one of the system's own "
                    f"stacks ({', '.join(stacks)})"
                    + unverified_note(config_result(context, "pam", path)),
                    [f"path:{path}"],
                    [context.change_ref("pam_rules", key, "added") for key in keys],
                    new=any(context.new_since_previous("pam_rules", key) for key in keys),
                    uncertain=uncertain,
                    variant="include_only",
                )
            )
        for how, items in hows:
            for key, item in items.items():
                if how == "added" and item.get("path") in include_only:
                    continue
                module = pam_module(key)
                # A line of a pam.d file that is its distribution package's own (#250), as
                # the file is now: the update's, unless it runs a program. A file gone, or
                # one authselect made, isn't checked here.
                path = item.get("path") if isinstance(item.get("path"), str) else None
                result = config_result(context, "pam", path) if path else None
                file_how = (result or {}).get("how") or "changed"
                if module != "pam_exec.so" and explains(result, file_how):
                    lines_explained.append(("pam_rules", key, how, path, result))
                    continue
                if module != "pam_exec.so" and how == "added" and from_new_package(result):
                    lines_new.append(("pam_rules", key, how, path, result))
                    continue
                findings.append(
                    Finding(
                        "pam.changes",
                        f"A PAM line was {how}"
                        + (" that runs a program (pam_exec)" if module == "pam_exec.so" else ""),
                        COMPROMISE,
                        "high",
                        key + unverified_note(result),
                        [f"path:{item.get('path')}"] + ([f"module:{module}"] if module else []),
                        [context.change_ref("pam_rules", key, how)],
                        new=context.new_since_previous("pam_rules", key),
                        uncertain=uncertain,
                    )
                )
        modules = context.items("pam")
        explained: list[tuple[str, str, dict]] = []
        reported: set[str] = set()
        for how, entries in (
            ("added", (context.changes("pam") or {}).get("added", {})),
            ("changed", (context.changes("pam") or {}).get("changed", {})),
        ):
            for path, fields in entries.items():
                if "/security/" not in path:
                    continue
                # A change in content, or a mode or owner change that leaves the
                # module dangerous (a harmless one, a package's own, is no sign).
                if how == "changed" and not (
                    CONTENT & set(fields)
                    or (NOT_CONTENT & set(fields) and _unsafe(modules.get(path) or {}))
                ):
                    continue
                result = official_result(context, path, modules)
                reported.add(path)
                finding = _pam_module_finding(context, path, how, fields, result, modules)
                if finding is None:
                    explained.append((path, how, result))
                else:
                    findings.append(finding)
        if explained:
            findings.append(_pam_modules_updated(context, explained))
        for path, lines, common in _orders(context, "pam", line_order.pam_moved, "pam_rules"):
            result = config_result(context, "pam", path)
            runs = any(pam_module(f"{path}: {line}") == "pam_exec.so" for line in lines)
            if not runs and explains(result, (result or {}).get("how") or "changed"):
                lines_explained.append(("pam", path, "changed", path, result))
                continue
            findings.append(
                Finding(
                    "pam.changes",
                    "PAM lines are in another order",
                    COMPROMISE,
                    "high",
                    f"{path}: PAM takes its lines in turn, and these stand elsewhere than at the"
                    f" baseline: {_some(lines)}" + unverified_note(result),
                    [f"path:{path}"],
                    [{"item": ["pam_rules", f"{path}: {line}"]} for line in lines[:20]],
                    variant="order",
                    **common,
                )
            )
        findings += _pam_service_links(context, lines_explained)
        what = "PAM configuration files"
        if lines_explained:
            findings.append(updated(context, "pam.changes", what, lines_explained))
        if lines_new:
            findings.append(updated(context, "pam.changes", what, lines_new, new=True))
    findings += _pam_writable(context)
    findings += _authselect_changes(context)
    findings += _unchanged_modules_that_differ(context, reported if diff is not None else set())
    findings += _owner_changes(context, reported if diff is not None else set())
    findings += _pam_owner_records(context, reported if diff is not None else set())
    findings += _packages_unread(context)
    findings += _unhashed_modules(context, reported if diff is not None else set())
    findings += _modules_elsewhere(context)
    for path in context.items("unowned_executables"):
        # Any name: PAM loads a module by its path.
        if "/security/" in path and not UPDATE_TEMPORARY.search(path):
            findings.append(
                Finding(
                    "pam.changes",
                    "A PAM module that no package installed",
                    COMPROMISE,
                    "high",
                    path,
                    [f"path:{path}"],
                    [{"item": ["unowned_executables", path]}],
                )
            )
    return findings
