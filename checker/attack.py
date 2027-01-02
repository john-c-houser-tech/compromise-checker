"""MITRE ATT&CK technique IDs for findings (plans/attack-ids-plan-2026-12-11.md).

A finding's IDs name the techniques it is a sign of: usually one, at most three. They describe
the finding and play no part in its band or score. Hygiene findings get none: ATT&CK lists what
intruders do, and hygiene is not a sign of one. Exposures get one only where a technique fits.

Informational findings get none either: they show ordinary activity for completeness.

The names come from MITRE's published data through scripts/attack_names.py, which writes
checker/packs/attack_techniques.json: every current technique a Linux server's findings can show,
which threat packs may name too (it sits beside the pack format, which reads it). Its test fails
if an ID below isn't in that file, so a revoked or renamed technique is caught when ATT&CK
moves."""

from __future__ import annotations

import json
import re
from functools import cache
from importlib.resources import files
from typing import Any

from checker.checks import COMPROMISE, EXPOSURE

NAMES_FILE = "attack_techniques.json"
URL = "https://attack.mitre.org/techniques/{}/"
MOST = 3
# A technique a server's findings can show: it is done on Linux, in its containers, against its
# cloud's metadata, or (reconnaissance) aimed at it. The names file holds every current one.
PLACES = frozenset({"Linux", "Containers", "IaaS", "PRE"})
_ID = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
# docs/checks.md's table is written between these lines (scripts/attack_names.py --docs).
DOCS_START = "<!-- attack table: written by scripts/attack_names.py --docs -->"
DOCS_END = "<!-- end of attack table -->"

# A check's techniques: a tuple for every finding it raises, or by variant, with "*" for the
# variants not named (and for a finding with none). Every check is listed, an empty tuple where
# no technique fits, so a new check needs a decision here (its test says so). A variant that
# says a change has an ordinary explanation (the system's own packages, a home's start-up files
# copied from /etc/skel) gets none: that finding is there to be seen, not a sign of anyone.
_Techniques = tuple[str, ...] | dict[str, tuple[str, ...]]

COMPROMISE_TECHNIQUES: dict[str, _Techniques] = {
    # Files
    "files.scratch": ("T1105",),  # Ingress Tool Transfer
    "files.deceptive": ("T1036.005", "T1564.001"),  # Match Legitimate Name; Hidden Files
    "files.dev": ("T1564.001",),  # Hidden Files and Directories
    "files.web": {
        **dict.fromkeys(
            ("new_script", "changed_script", "upload_script", "double_extension"), ("T1505.003",)
        ),  # Web Shell
        "program": ("T1105",),  # Ingress Tool Transfer: a program dropped where scripts belong
        "*": (),  # a link out of the web root; application code no request reaches
    },
    "files.backdated": ("T1070.006",),  # Timestomp
    # Setuid and Setgid (capabilities too); a device node out of place shows no such mechanism.
    "files.privileged": {"device": (), "*": ("T1548.001",)},
    "files.covered": {"unread": (), "*": ("T1564.013",)},  # Hide Artifacts: Bind Mounts
    "files.unowned": ("T1036.005",),  # Match Legitimate Resource Name or Location
    "package.changed": {
        "program": ("T1554",),  # Compromise Host Software Binary
        "privilege": ("T1548.001",),  # Setuid and Setgid (capabilities too)
        "permissions": ("T1222.002",),  # Linux and Mac File and Directory Permissions Modification
        "*": (),  # another package file (documentation), a mode only, the checksum lists
    },
    # Web
    "web.worker_child": ("T1505.003", "T1059.004"),  # Web Shell; Unix Shell
    "web.new_script_hit": ("T1505.003",),  # Web Shell
    "web.exploit": {
        "refused": ("T1595.002",),  # refused: scanners send these to every site
        "*": ("T1190",),  # answered: Exploit Public-Facing Application
    },
    "web.errors": ("T1595.002",),  # Vulnerability Scanning
    "web.noise": ("T1595.003",),  # Wordlist Scanning
    # Accounts and logins
    "account.uid0": ("T1136.001", "T1098"),  # Create Local Account; Account Manipulation
    "account.changes": {
        "new": ("T1136.001",),  # Create Account: Local Account
        "removed": ("T1531",),  # Account Access Removal
        "root_group": ("T1098.007",),  # Additional Local or Domain Groups
        "service_login": ("T1098",),  # Account Manipulation
        "*": ("T1098",),
    },
    "account.log_changes": {
        "created": ("T1136.001",),
        "deleted": ("T1531",),
        "locked": ("T1531",),
        "group_member_added": ("T1098.007",),
        "group_members_set": ("T1098.007",),
        "*": ("T1098",),  # modified, renamed, unlocked, a group created or a member removed
    },
    "sudo.rules": ("T1548.003",),  # Sudo and Sudo Caching
    "group.privileged": ("T1098.007",),  # Additional Local or Domain Groups
    "ssh.authorized_keys": ("T1098.004",),  # SSH Authorized Keys
    "ssh.guessed": ("T1110.001", "T1021.004"),  # Password Guessing; Remote Services: SSH
    "ssh.login": ("T1078.003", "T1021.004"),  # Valid Accounts: Local Accounts; SSH
    "ssh.login_hours": ("T1078.003", "T1021.004"),
    "account.password": {
        "password_changed": ("T1098",),  # Account Manipulation
        "su": ("T1078.003",),  # Valid Accounts: Local Accounts
        "su_failed": ("T1078.003",),
        "sudo_failed": ("T1548.003",),  # Sudo and Sudo Caching
        "sudo_denied": ("T1548.003",),
    },
    "sshd.config": {
        "keys": ("T1098.004",),  # SSH Authorized Keys: where keys and principals come from
        "authentication": ("T1556",),  # Modify Authentication Process
        "forwarding": ("T1572",),  # Protocol Tunneling
        "*": (),  # a banner, a port, a subsystem and the like
    },
    "pam.changes": {
        # Explained by the distribution's own packages, or a folder looked in for the first time.
        **dict.fromkeys(
            (
                "official_update",
                "package_update",
                "package_new",
                "authselect_config",
                "new_package",
                "version_unknown",
                "first_look",
                "package_exec",  # a pam_exec line as its signed package ships it
            ),
            (),
        ),
        # What couldn't be checked: a gap, not evidence of a change.
        **dict.fromkeys(
            (
                "unexamined",
                "owners_cut",
                "owners_unread",
                "packages_unread",
                "owner_unverified",
                "version_unverified",
                "unhashed",
            ),
            (),
        ),
        "*": ("T1556.003",),  # Pluggable Authentication Modules
    },
    # Covering tracks
    "logs.cleared": ("T1685.006",),  # Clear Linux or Mac System Logs
    "logs.stopped": {
        "audit_image": ("T1685.004",),
        "audit_daemon": ("T1685.004",),  # Disable or Modify Linux Audit System Log
        "audit_rules": ("T1685.004",),
        # A fake with its name running from elsewhere: Match Legitimate Resource Name.
        "moved": ("T1036.005", "T1685"),
        "*": ("T1685",),  # Disable or Modify Tools: a logging unit or service stopped
    },
    "logs.journald_config": ("T1685",),  # Disable or Modify Tools
    "history.disabled": {
        "emptied": ("T1070.003",),  # Clear Command History
        "deleted": ("T1070.003",),
        "*": ("T1690",),  # Prevent Command History Logging
    },
    "mac.disabled": ("T1685",),  # Disable or Modify Tools
    "agent.stopped": {"moved": ("T1036.005", "T1685"), "*": ("T1685",)},
    "clock.jump": (),  # setting the clock by hand has ordinary reasons; no technique fits
    # Containers
    "container.privileged": ("T1611",),  # Escape to Host
    "container.host_namespace": ("T1611",),
    "container.new": ("T1610",),  # Deploy Container
    # Kernel
    "kernel.oom_kill": (),
    "kernel.segfault": (),  # a crash may be an exploit tried, or a bug: too weak to name one
    "kernel.errors": (),
    # Kernel Modules and Extensions; a Rootkit only where no loaded module explains the taint.
    # A warning or machine check (`flags`) shows no module.
    "kernel.taint": {"unexplained": ("T1014", "T1547.006"), "flags": (), "*": ("T1547.006",)},
    "kernel.core_dump": (),
    # Mail
    "mail.web_user": ("T1496.002",),  # Bandwidth Hijacking: the server sending others' mail
    "mail.relay": (),  # a changed relay host routes the mail elsewhere: no technique fits
    "mail.volume": ("T1496.002",),
    "mail.domains": ("T1496.002",),
    # Processes
    "process.hidden": {"covered": ("T1564.013",), "*": ("T1014",)},  # Bind Mounts; Rootkit
    "process.executable": {
        "memory": ("T1620",),  # Reflective Code Loading
        "scratch": ("T1105",),  # Ingress Tool Transfer
        "deleted": ("T1070.004",),  # File Deletion
        "kernel_thread": ("T1036.005",),  # Match Legitimate Resource Name or Location
        "*": (),  # a program an update replaced (hygiene)
    },
    "process.reverse_shell": ("T1059.004",),  # Unix Shell
    "process.miner": ("T1496.001",),  # Compute Hijacking
    "process.injected": {
        "libffi": (),
        "memory": ("T1055", "T1620"),  # Process Injection; Reflective Code Loading
        "shared": ("T1055", "T1620"),
        "*": ("T1055",),  # mapped from a file: scratch, deleted or replaced
    },
    # Network
    "net.listener": (),
    "net.peer": {"tor": ("T1090.003",), "*": ()},  # Multi-hop Proxy
    "net.metadata": ("T1552.005",),  # Cloud Instance Metadata API
    "net.directory": {
        "smb_winrm": ("T1021",),  # Remote Services
        "ldap_kerberos": ("T1087.002",),  # Account Discovery: Domain Account
        "*": ("T1021",),
    },
    "net.tunnel": ("T1572", "T1021.004"),  # Protocol Tunneling; SSH
    "net.hidden_listener": ("T1014",),  # Rootkit: a listener hidden from the server's tables
    "net.config": {
        "firewall": ("T1686",),  # Disable or Modify System Firewall
        # An empty chain that blocks nothing; hosts, resolver and TCP wrappers files; what the
        # collection itself changed.
        "*": (),
    },
    "net.firewall_comment": ("T1686",),
    "net.managed_chain": ("T1686", "T1036"),  # and Masquerading
    "net.f2b_chain_rule": ("T1686",),
    "net.promiscuous": ("T1040",),  # Network Sniffing
    "net.transfer": {
        "archive": ("T1560.001", "T1074.001"),  # Archive via Utility; Local Data Staging
        "tool": ("T1105", "T1048"),  # a transfer tool talking out: either way
        "*": (),  # traffic counters: normal for a server that serves files
    },
    # Threat packs: the technique depends on the threat, so it comes from the pack's `attack`
    # (checker/packs/format.py, decision 10), through the finding's `pack_attack`.
    "pack.detection": (),
    "pack.exposure": (),
    # Persistence
    "persistence.ld_preload": ("T1574.006",),  # Dynamic Linker Hijacking
    "persistence.changes": {
        **dict.fromkeys(("package_update", "package_new", "skel_copy"), ()),
        "home_bin": ("T1574.007",),  # Path Interception by PATH Environment Variable
        "home_bin_system": ("T1574.007",),
        "home_bin_unchecked": ("T1574.007",),
        "cron": ("T1053.003",),  # Cron
        "at": ("T1053.002",),  # At
        "loader": ("T1574.006",),  # Dynamic Linker Hijacking
        "systemd": ("T1543.002", "T1053.006"),  # Systemd Service; Systemd Timers
        # Unix Shell Configuration Modification; RC Scripts; XDG Autostart Entries
        "startup": ("T1546.004", "T1037.004", "T1547.013"),
        "hooks": ("T1546.016", "T1546.017"),  # Installer Packages; Udev Rules
        "*": (),
    },
    "persistence.at_jobs": ("T1053.002",),  # At
    "persistence.homes": {
        "home_bin_shadow": ("T1574.007",),
        "unit": ("T1543.002",),  # Systemd Service
        "autostart": ("T1547.013",),  # XDG Autostart Entries
        "*": (),  # linger: user units start at boot, which shows no unit of its own
    },
    "persistence.unit_folders": ("T1543.002",),  # Systemd Service
    "persistence.start_programs": {"updated": (), "*": ("T1542.003",)},  # Bootkit
    # Reboots and software
    # Shutdown/Reboot only when nothing explains it; an unclean one is a crash or power loss.
    "system.reboot": {"unexplained": ("T1529",), "*": ()},
    "software.packages": (),
    "software.repository": {
        "key": ("T1553",),
        "signatures": ("T1553",),
        "*": (),
    },  # Subvert Trust Controls
    "software.tools": {
        "attack_tool": ("T1105",),  # Ingress Tool Transfer
        "compiler": (),  # a compiler installed: nothing was compiled yet
        "*": ("T1105",),
    },
    "software.global": (),
}

# Exposures where a technique fits. The rest, threat packs' included until A.4, get none.
EXPOSURE_TECHNIQUES: dict[str, _Techniques] = {
    "files.web": ("T1552.001",),  # Unsecured Credentials: Credentials In Files
    "mail.relay": (),
    "pack.exposure": (),
}


def _pick(listed: _Techniques | None, variant: str | None) -> tuple[str, ...]:
    if listed is None:
        return ()
    if isinstance(listed, tuple):
        return listed
    if variant is not None and variant in listed:
        return listed[variant]
    return listed.get("*", ())


def techniques(
    check: str,
    category: str,
    variant: str | None = None,
    band: str | None = None,
    given: object = None,
) -> list[str]:
    """The technique IDs for a finding, most telling first; an empty list where none fits.
    `band` is the finding's final one: an informational finding is ordinary activity shown for
    completeness (John, 2026-12-11), so it gets none. A threat pack's findings take theirs from
    the pack (`given`, the finding's `pack_attack`): its loader has checked them."""
    if band == "info":
        return []
    if check.startswith("pack."):
        if category not in (COMPROMISE, EXPOSURE) or not isinstance(given, list):
            return []
        return [t for t in given if isinstance(t, str)][:MOST]
    if category == COMPROMISE:
        return list(_pick(COMPROMISE_TECHNIQUES.get(check), variant))
    if category == EXPOSURE:
        return list(_pick(EXPOSURE_TECHNIQUES.get(check), variant))
    return []


def mark(findings: list[dict[str, Any]]) -> None:
    """Set each finding's `attack`, its technique IDs, from its band as it now stands: run
    whenever a whitelist or maintenance window has had its say, since either can make a
    finding informational or undo that."""
    for finding in findings:
        finding["attack"] = techniques(
            finding.get("check", ""),
            finding.get("category", ""),
            finding.get("variant"),
            finding.get("band"),
            finding.get("pack_attack"),
        )


def all_ids() -> set[str]:
    """Every technique ID the mapping names."""
    found: set[str] = set()
    for table in (COMPROMISE_TECHNIQUES, EXPOSURE_TECHNIQUES):
        for listed in table.values():
            for ids in [listed] if isinstance(listed, tuple) else listed.values():
                found.update(ids)
    return found


@cache
def names() -> dict[str, Any]:
    """The names file: ATT&CK's version and, for each technique used, its name and tactics."""
    return json.loads(files("checker.packs").joinpath(NAMES_FILE).read_text(encoding="utf-8"))


def describe(technique: str) -> dict[str, Any]:
    """An ID with its name, its tactics' names and its page, for reports."""
    held = names()
    known = held["techniques"].get(technique, {})
    return {
        "id": technique,
        "name": known.get("name", technique),
        "tactics": [held["tactics"].get(tactic, tactic) for tactic in known.get("tactics", [])],
        "url": URL.format(technique.replace(".", "/")),
    }


def shown(ids: object) -> list[dict[str, Any]]:
    """A finding's `attack` IDs described for a report or page: what isn't an ID this tool
    knows the name of is left out, so a damaged or older record can't make a link."""
    if not isinstance(ids, list):
        return []
    known = names()["techniques"]
    return [describe(t) for t in ids if isinstance(t, str) and _ID.fullmatch(t) and t in known]


def _cell(ids: tuple[str, ...]) -> str:
    if not ids:
        return "none"
    return "<br>".join(f"[{d['id']}]({d['url']}) {d['name']}" for d in map(describe, ids))


def docs_table() -> str:
    """The table in docs/checks.md: each check, and kind where kinds differ, with its techniques."""
    lines = [
        DOCS_START,
        "",
        "| Check | Kind | Techniques |",
        "|---|---|---|",
    ]
    for category, table in (("", COMPROMISE_TECHNIQUES), (" (exposure)", EXPOSURE_TECHNIQUES)):
        for check, listed in table.items():
            if check.startswith("pack."):
                continue  # from the pack, below
            if isinstance(listed, tuple):
                lines.append(f"| `{check}`{category} | | {_cell(listed)} |")
                continue
            kinds: dict[tuple[str, ...], list[str]] = {}
            for variant, ids in listed.items():
                if variant != "*":
                    kinds.setdefault(ids, []).append(f"`{variant}`")
            rows = [(", ".join(named), ids) for ids, named in kinds.items()]
            if "*" in listed:
                rows.append(("any other" if rows else "", listed["*"]))
            for number, (kind, ids) in enumerate(rows):
                shown_check = f" `{check}`{category} " if number == 0 else " "
                lines.append(f"|{shown_check}| {kind} | {_cell(ids)} |")
    lines += [
        "| `pack.detection` | | the detection's own `attack`, from its pack |",
        "| `pack.exposure` (exposure) | `cant_judge` | none |",
        "| | any other | the pack's `attack`, for its threat |",
        "",
        DOCS_END,
    ]
    return "\n".join(lines)
