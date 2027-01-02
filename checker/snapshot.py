"""A host's state at collection time, from a bundle (DESIGN.md §6), and the
differences between two such snapshots (§7).

A snapshot is a set of sections — accounts, sudo rules, authorized keys,
persistence files, listening sockets… — each a map from a stable key (a
name, a path) to that item's facts. Each section also says whether it is
complete: a module that failed, ran out of time or was cut short, a file it
couldn't read, leaves its section incomplete, and a comparison then never
reports what is merely missing from it as removed."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import shlex
from collections import Counter
from collections.abc import Container, Iterator
from dataclasses import dataclass, field
from typing import Any

from checker import record_shapes
from checker.protocol import Error, Manifest, Record, SourceEnd, SourceStart, Trailer
from checker.record_shapes import misshapen, misshapen_meta

# 12: PHP settings, package history; 13: sites' .user.ini, .htaccess; 14: nft blocks read
# whole, fail2ban's banned addresses; 15: nft's JSON beside its text
SNAPSHOT_VERSION = 41
# 5: network; 6: logging, history flags; 7: software; 8: mail; 9: web; 10: containers;
# 11: the folders web servers serve; 16: a /run file's content no longer brings back its
# inode and times; 17: PAM modules' owners (#189); 18: packages listed twice marked;
# 19: config and start-up files' owners (#250); 20: the bytes a text's hash covers;
# 21: authselect's profile and features, and its generated files' text (#250); 22-23: the
# resolver; 24: PAM's vendor folders (/usr/lib/pam.d), and which PAM folders were looked in;
# 25: the boot's time, and how much of fail2ban's log was read (live: "boot", "fail2ban_log");
# 26: rules in fail2ban's chains that fail2ban doesn't write, and the listings they were looked
# for in (live: "f2b_chain_rules", "f2b_chain_sources"); fail2ban's chains' settings, and the rule
# its nftables action writes in its own table, compared; 27: records and files whose values aren't
# as the collector sends them set aside as gaps (live: "set_aside"; GHSA-96cr-658g-hm2c); 28: for
# the outside port scan's check, the server's own addresses, the ports its firewall forwards (from
# every rule, other software's chains too) and IPVS serves (live: "addresses", "forwarding",
# "ip_vs"; plans/outside-port-scan-plan-2026-12-11.md); 29: the firewall listings that failed, there
# too (live: "forwarding" "failed"); 30: os-release's ID_LIKE in host "os", for a derivative's
# family (plans/arch-omarchy-plan-2026-12-17.md); 31: pacman's database and log gaps in packages
# and package_history; 32: pacman's repositories in order, and their signature levels
# (package_sources); 33: pacman's packages' build dates and validation (live "package_builds", for
# the check against Arch's and Omarchy's signed packages, A.4b); 34: the system's start-up places
# in the scope record (home_startup_scope's "system", A.5c); 35: pacman packages' own
# declarations of their files' modes and owners (live "declared_states": tmpfiles.d, Postfix's
# postfix-files, each exactly its package's, A.6); 36: whether there is a login database that isn't
# read (live "login_database_unread"); 37: repository files' owners (live "repository_owners");
# 38: what rpm packages' own services say of their folders (live "package_services"); 39: every
# place systemd reads, and which those are (live "systemd_scope"), where links out of them lead,
# and vendor files there no package owns (live "unowned_boot_files"); 40: kmod's device lists
# (_KMOD_LISTS) aren't SSH settings; 41: mounts over the system's folders and the kernel's lists
# (mounts), which no longer make a whole search incomplete; units in memory for signed-in
# accounts, folders systemd was told to load units from (unit_folders), and the start-up disk's
# programs that no package owns (start_programs); the order of sudoers', sshd's and PAM's lines

WTMPDB = "/var/lib/wtmpdb/wtmp.db"  # where newer systems keep logins and boots, in SQLite
MAX_DECLARED_FILES = 2000  # pacman packages' declaration files, and their lines in all (A.6)
MAX_DECLARED_LINES = 20000
MAX_PACKAGE_SERVICES = 200  # the units of rpm packages with a folder whose mode changed
MAX_PAM_OWNERS = 2000  # the collector sends at most this many (#189)
MAX_CONFIG_OWNERS = 4000  # and at most this many for config and start-up files (#250)
MAX_REPOSITORY_OWNERS = 500  # and for the package managers' repository files
# authselect (#250): its settings, and the directory of the files it generates from them.
AUTHSELECT_CONF = "/etc/authselect/authselect.conf"
AUTHSELECT_DIR = "/etc/authselect/"
AUTHSELECT_USER_NSSWITCH = "/etc/authselect/user-nsswitch.conf"
MAX_AUTHSELECT_LINES = 2000  # lines kept of one generated file (a few dozen, really)
# Owner records, by record name: where they're kept in live, and how many.
_OWNER_RECORDS = {
    "pam_module_owner": ("pam_owners", MAX_PAM_OWNERS),
    "config_file_owner": ("config_owners", MAX_CONFIG_OWNERS),
    "repository_file_owner": ("repository_owners", MAX_REPOSITORY_OWNERS),
}
_OWNER_SUMMARIES = {
    "pam_owners_summary": "pam_owners",
    "config_owners_summary": "config_owners",
    "repository_owners_summary": "repository_owners",
}
MAX_CLAIMS = 8  # packages listing one PAM module path, when several do

# Section: (what it holds, the collector modules it comes from).
SECTIONS: dict[str, tuple[str, tuple[str, ...]]] = {
    "host": (
        "operating system, kernel, machine id, kernel taint and module policy",
        ("host_facts", "kernel_modules"),
    ),
    "accounts": ("accounts, with their password status", ("accounts",)),
    "groups": ("groups and their members", ("accounts",)),
    "shell_history": ("shell history files (size and times)", ("accounts",)),
    "sudo_rules": ("sudoers lines, per file", ("sudoers",)),
    "sudo_files": ("sudoers files", ("sudoers",)),
    "authorized_keys": ("authorized SSH keys, by fingerprint", ("ssh",)),
    "sshd_config": ("sshd configuration lines, per file and Match block", ("ssh",)),
    "ssh_files": ("sshd configuration files, key files and .ssh directories", ("ssh",)),
    "pam": ("PAM configuration and module files", ("pam",)),
    "pam_rules": ("PAM configuration lines, per file", ("pam",)),
    "authselect": ("authselect's profile and features", ("pam",)),
    "cron": ("cron and at files", ("cron",)),
    "systemd": ("systemd units, drop-ins and generators", ("systemd",)),
    "unit_folders": ("folders systemd was told to load units from", ("systemd",)),
    "startup": ("start-up scripts and shell start-up files", ("startup",)),
    "hooks": ("package-manager hooks and udev rules", ("hooks",)),
    "crash_dumps": ("crash dumps", ("crash_dumps",)),
    "kernel_modules": ("loaded kernel modules", ("kernel_modules",)),
    "mounts": ("mounts over the system's folders and the kernel's lists", ("processes",)),
    "package_changes": ("package files that differ from their package", ("package_verify",)),
    "checksum_store": ("the package managers' own checksum lists", ("package_verify",)),
    "privileged_files": (
        "set-user-ID, set-group-ID, capability and device files, in system directories and"
        " elsewhere",
        ("system_files", "unusual_files"),
    ),
    "unowned_executables": (
        "executables in system directories that no package installed",
        ("system_files",),
    ),
    "start_programs": ("start-up programs that no package owns", ("system_files",)),
    "unusual_files": ("unusual files in writable and web directories", ("unusual_files",)),
    "web_files": ("executable or script files in web roots", ("unusual_files",)),
    "listeners": ("listening and raw sockets, with their programs", ("processes",)),
    "peers": (
        "outbound connections open at collection, by program and remote network and port",
        ("processes",),
    ),
    "network_files": (
        "resolver, hosts, TCP-wrapper and firewall configuration files",
        ("network",),
    ),
    "resolver": ("resolv.conf's settings, as glibc reads them", ("network",)),
    "interfaces": ("network interfaces: flags, state, bridges", ("network",)),
    "firewall_rules": ("the firewall's loaded rules, line by line", ("network",)),
    "log_config": ("journald, rsyslog, audit and SELinux configuration files", ("logging_state",)),
    "packages": ("installed packages: version, architecture, install time", ("software",)),
    "software_files": ("package repositories (text) and signing keys (hashes)", ("software",)),
    "global_packages": ("Python and Node packages installed system-wide by hand", ("software",)),
    "package_sources": (
        "pacman's repositories, in the order it installs from, and their signature levels",
        ("software",),
    ),
    "logging": (
        "SELinux and AppArmor state, journald storage, logging services and security agents"
        " running",
        ("logging_state", "processes"),
    ),
    "mail_files": ("Postfix and Exim configuration files", ("mail",)),
    "web_config": ("nginx, Apache and PHP-FPM configuration files", ("web_logs",)),
    "php_settings": (
        "PHP's settings: each ini file's directives, PHP-FPM pools' php_value lines, and the"
        " PHP lines of sites' .user.ini and .htaccess files in the web roots",
        ("web_logs", "unusual_files"),
    ),
    "package_history": (
        "package changes from dpkg's or pacman's log or dnf's history (the changes are events)",
        ("software",),
    ),
    "web_served": (
        "the folders nginx and Apache serve (root, alias, DocumentRoot, Alias), per file",
        ("web_logs",),
    ),
    "containers": (
        "Docker and Podman containers: image, privilege, capabilities, namespaces, devices, mounts",
        ("containers",),
    ),
    "mail_config": (
        "mail server settings: relay host, trusted networks, relay restrictions, services",
        ("mail",),
    ),
}

# Every module the sections come from: a bundle that planned them all is a
# full collection.
FULL = frozenset(m for _, modules in SECTIONS.values() for m in modules)

# Sections holding masked text, hashes of it, or masked names: a new masking
# version can change them without any change on the host.
_MASKED = {
    "software_files",
    "log_config",
    "firewall_rules",
    "network_files",
    "sudo_rules",
    "pam_rules",
    "authselect",
    "sshd_config",
    "sudo_files",
    "ssh_files",
    "pam",
    "cron",
    "systemd",
    "startup",
    "hooks",
    "authorized_keys",
    "unusual_files",
    "web_files",
    "listeners",
    "shell_history",
    "mail_files",
    "mail_config",
    "web_config",
    "web_served",
    "php_settings",
    "containers",
}

# Which section a module's text sources and file records go to.
_FILE_SECTIONS = {
    "sudoers": "sudo_files",
    "ssh": "ssh_files",
    "pam": "pam",
    "cron": "cron",
    "systemd": "systemd",
    "startup": "startup",
    "hooks": "hooks",
    "crash_dumps": "crash_dumps",
    "network": "network_files",
    "logging_state": "log_config",
    "software": "software_files",
    "mail": "mail_files",  # configuration only: mail logs are read for events
    "web_logs": "web_config",  # configuration only: web logs are read for events
}
_FILE_RECORDS = {
    "file",
    "module_file",
    "config_link",
    "home_startup_file",
    "authorized_keys_file",
    "ssh_dir",
    "include_dir",
}
# What changes in the firewall's output without the rules changing:
# counters, quotas used, timeouts running down, last-used times, and a big
# set's elements (a blocklist): left out of the compared lines.
_VOLATILE = (
    (re.compile(r"\bcounter packets \d+ bytes \d+"), "counter"),
    (re.compile(r"\bpackets \d+ bytes \d+"), ""),
    (re.compile(r"\bused \d+ \w+"), ""),
    (re.compile(r"\bexpires \S+"), ""),
    (re.compile(r"\blast used \S+(?: ago)?"), ""),
    (re.compile(r"\[\d+:\d+\]"), ""),
    (re.compile(r"# count \d+"), ""),
    (re.compile(r"\{ # progname \S+$"), "{"),  # a table its owner holds (firewalld)
    (re.compile(r"\[\d+ elements, sha256 [0-9a-f]+\]"), "[a large set: elements not compared]"),
)
# Chains other software rewrites all the time (Docker, Kubernetes, CNI
# plugins, fail2ban): one line saying they're there, not their rules.
# DOCKER-USER is where administrators put their own rules: compared.
_MANAGED_CHAIN = re.compile(
    r"^(?!DOCKER-USER$)(?:DOCKER|KUBE-|cali-|CILIUM|f2b-|FLANNEL|CNI-|LIBVIRT_|ts-)",
    re.IGNORECASE,
)
_NFT_TABLE = re.compile(r"^table (\S+ \S+) \{$")
_NFT_BLOCK = re.compile(r"^(.+) \{$")
# fail2ban's banned addresses, as its nftables action names them. Only these:
# another table's set may be what a rule lets traffic in by.
_BANNED_SET = re.compile(r"^addr6?-set-[\w-]+$", re.IGNORECASE)
_BANNED_TABLE = re.compile(r"^f2b-", re.IGNORECASE)
_NFT_NAMED = re.compile(r"^(chain|set|map) (.+) \{$")
_MANAGED = "(managed by other software: rules not compared)"
_PLAIN_NAME = re.compile(r"[\w.-]+")


def _firewall_clean(line: str) -> str:
    text = line.strip()
    for pattern, replacement in _VOLATILE:
        text = pattern.sub(replacement, text)
    return " ".join(text.split())


def _placed(lines: list[str], literal: bool) -> list[tuple[str, str, str, str]]:
    """Each line that counts, cleaned, with its table, block and chain. Any
    line ending in `{` opens a block, known or not (nft's `ct helper`), so
    the `}` that closes it can't be taken for the table's. Only nft's lines:
    iptables-save's start with `-` or `:`, whatever they end in."""
    placed = []
    table = block = ""
    depth = 0
    for line in lines:
        if not line.strip() or (line.strip().startswith("#") and not literal):
            continue
        text = _firewall_clean(line)
        if text == "}":
            depth = max(depth - 1, 0)
            if depth <= 1:
                block = ""
            if depth == 0:
                table = ""
            continue
        if match := _NFT_TABLE.match(text):
            table, block, depth = match.group(1), "", 1
        elif text.startswith(("-", ":")):
            pass
        elif match := _NFT_BLOCK.match(text):
            if depth == 1:
                block = match.group(1)
            depth += 1
        elif depth == 0 and re.fullmatch(r"\*\w+", text):  # iptables-save: a table
            table, block = text[1:], ""
        chain = block.split(" ", 1)[1] if block.startswith("chain ") else ""
        if text.startswith(("-A ", "-I ")):  # iptables-save: the chain is in the line
            chain = text.split()[1]
        placed.append((table, block, chain, text))
    return placed


def _nft_headers(lines: list[str]) -> Counter[tuple[str, str]]:
    """Each table, chain, set and map the text reads as having, cleaned as
    _placed cleans it, however deep: what can give a line its place."""
    found: Counter[tuple[str, str]] = Counter()
    table = ""
    for line in lines:
        text = _firewall_clean(line)
        if match := _NFT_TABLE.match(text):
            table = match.group(1)
            found["", f"table {table}"] += 1
        elif match := _NFT_NAMED.match(text):
            found[table, f"{match.group(1)} {match.group(2).strip(chr(34))}"] += 1
    return found


def firewall_text_is_odd(lines: list[str]) -> bool:
    """What real nft never prints unless a comment put it there: an unbalanced
    quote, or the same table, chain or set twice (a comment recreating a
    chain's rules, the real ones hidden after it)."""
    if any(line.count('"') % 2 for line in lines):
        return True
    return any(count > 1 for count in _nft_headers(lines).values())


def nft_text_beyond_json(text: list[str], lines: list[str]) -> int:
    """Tables, chains, sets and maps the text has and nft's JSON doesn't. To pass
    a line off as a chain's, a comment must print that chain's header, and the
    JSON lists what really exists whatever the comment holds, or wherever: xt's
    arguments, a string JSON can't carry and an object too big to send included.
    A chain the text lacks is no matter: that can only make lines show as gone."""
    listed: Counter[tuple[str, str]] = Counter()
    for line in lines:
        if not line.startswith("{"):
            continue
        ((kind, body),) = json.loads(line).items()
        if not isinstance(
            body, dict
        ):  # nft never prints one; it lists nothing (GHSA-jg55-443r-wj9p)
            continue
        if kind == "table":
            listed["", f"table {body.get('family')} {body.get('name')}"] += 1
        elif kind in ("chain", "set", "map"):
            where = f"{body.get('family')} {body.get('table')}"
            listed[where, f"{kind} {body.get('name')}"] += 1
    return sum((_nft_headers(text) - listed).values())


def nft_json_odd_strings(lines: list[str]) -> int:
    """Strings in nft's JSON holding a line break or a quote: nothing an ordinary
    rule has, and all a comment needs to pass for structure in the text. Masking
    can take those away, when it withholds a value as a private key."""

    def odd(value: Any) -> int:
        if isinstance(value, str):
            return int("\n" in value or '"' in value or "[MASKED:private_key]" in value)
        if isinstance(value, list):
            return sum(odd(item) for item in value)
        if isinstance(value, dict):
            return sum(odd(item) for item in value.values())
        return 0

    return sum(odd(json.loads(line)) for line in lines if line.startswith("{"))


# A rule that makes a port answer from outside with no listener of the server's own: one sending
# it elsewhere (Docker's published ports, Kubernetes' node ports, a redirect, NETMAP's 1:1 map),
# or one the kernel answers itself (SYNPROXY's handshake, xtables-addons' TARPIT, DELUDE, CHAOS).
_ANSWERING = "DNAT|REDIRECT|TPROXY|NETMAP|SYNPROXY|TARPIT|DELUDE|CHAOS"
_FORWARDS = re.compile(
    r"(?:^|\s)(?:dnat|redirect|tproxy|synproxy)(?:\s|$)"
    # The whole word (not `DNAT-LOG`, a chain's name), and iptables' own targets are upper case:
    # a chain may be "dnat".
    rf"|-j\s+(?-i:{_ANSWERING})(?![\w-])"
    rf"|\btarget\s+\"?(?:{_ANSWERING})(?![\w-])"
    # An older nft prints a compat target it can't translate as `# xt_DNAT`.
    rf"|#\s*xt_(?:{_ANSWERING})(?![\w-])",
    re.IGNORECASE,
)
# What isn't a rule's action: a block's heading (a chain may be named "dnat"), a jump's target.
_DECLARATION = re.compile(
    r"^(?:table|chain|set|map|flowtable|counter|quota|limit|ct|secmark|synproxy)\s.*\{$"
)
# iptables' own targets are upper case; any other is a chain jumped to.
_JUMP = re.compile(rf"\b(?:jump|goto)\s+\S+|(?<!\S)-[jg]\s+(?!(?:{_ANSWERING})(?![\w-]))\S+")
# A quoted value (a log prefix, an interface's name) isn't rule syntax: emptied, unless it is one
# plain word, as iptables-nft quotes its targets (`xt target "DNAT"`).
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _unquoted(match: re.Match) -> str:
    return match.group(0) if re.fullmatch(r"[A-Za-z_]\w*", match.group(1)) else '""'


# A rule only for another protocol can't explain a TCP port. A negation (`! -p udp`,
# `l4proto != udp`) doesn't match, nor does a rule also naming TCP: those still count.
_OTHER_PROTOCOL = re.compile(
    r"(?<!!\s)-p\s+(?:udp|udplite|sctp|dccp|icmp|icmpv6|ipv6-icmp|gre|esp|ah)\b"
    r"|\b(?:l4proto|protocol|nexthdr)\s+(?:udp|udplite|sctp|dccp|icmp|icmpv6|ipv6-icmp|gre|esp|ah)\b"
    r"|(?:^|\s)(?:udp|udplite|sctp|dccp)\s+dport\b",
    re.IGNORECASE,
)
_TCP = re.compile(r"\btcp\b", re.IGNORECASE)
_COMMENT = re.compile(
    r'(?:-m comment )?--comment (?:"(?:[^"\\]|\\.)*"|\S+)|comment "(?:[^"\\]|\\.)*"'
)
_IPT_DPORT = re.compile(r"(!\s+)?--dports?\s+(\S+)")
# `[^{}]`, not `[^}]`: an unclosed brace mustn't send the search to the line's end each time.
_NFT_DPORT = re.compile(r"(?<![-\w])dport\s+(!=\s*)?(\{[^{}]*\}|\S+)(\s+v?map\b)?")
FORWARDING_RULES_KEPT = 20


def _port_ranges(text: str, ranges: str) -> list[tuple[int, int]] | None:
    """`80`, `8000-8100` (nft) or `8000:8100` (iptables), comma-separated: None if anything in
    it isn't a number (a service name, a set's name), so the rule counts for every port."""
    found = []
    for part in text.strip("{} ").split(","):
        part = part.strip()
        if not part:
            continue
        low, _, high = part.partition(ranges)
        # ASCII digits only: "²" is a digit to isdigit() and not to int().
        if not (low.isascii() and low.isdigit()) or (
            high and not (high.isascii() and high.isdigit())
        ):
            return None
        try:
            found.append((int(low), int(high or low)))
        except ValueError:  # thousands of digits: past what int() will read
            return None
    return found or None


def forwarded_ports(lines: list[str]) -> tuple[list[tuple[int, int]], bool, list[str]]:
    """The destination ports the firewall's rules that answer for a port (_FORWARDS) match,
    as ranges; whether one matches every port (no port named, a negation, a set or map); and
    the rules, a few, to show. nft's and iptables-save's text alike, one rule a line."""
    ranges: list[tuple[int, int]] = []
    every = False
    rules: list[str] = []
    # Comments first, across lines: nft prints a comment's newlines as they are, and what follows
    # one mustn't read as a rule of its own.
    whole = _QUOTED.sub(_unquoted, _COMMENT.sub("", "\n".join(lines)))
    for line in whole.splitlines():
        text = _JUMP.sub("", line).strip()
        if not text or text.startswith("#") or _DECLARATION.match(text):
            continue
        if not _FORWARDS.search(text):
            continue
        if _OTHER_PROTOCOL.search(text) and not _TCP.search(text):
            continue
        if len(rules) < FORWARDING_RULES_KEPT:
            rules.append(" ".join(text.split())[:200])
        matches = [(m.group(1), m.group(2), ":") for m in _IPT_DPORT.finditer(text)]
        matches += [(m.group(1) or m.group(3), m.group(2), "-") for m in _NFT_DPORT.finditer(text)]
        if not matches:
            every = True
            continue
        for negated, value, sep in matches:
            found = None if negated or value.startswith("@") else _port_ranges(value, sep)
            if found is None:
                every = True
            else:
                ranges.extend(found)
    return sorted(set(ranges)), every, rules


def ip_vs_ports(lines: list[str]) -> tuple[list[int], bool]:
    """The TCP ports IPVS's virtual services listen on, from /proc/net/ip_vs; and whether a
    service is chosen by firewall mark (FWM), which can be any port."""
    ports: set[int] = set()
    every = False
    for line in lines:
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "FWM":
            every = True
        elif parts[0] == "TCP" and len(parts) > 1:
            try:
                ports.add(int(parts[1].rsplit(":", 1)[1], 16))
            except (IndexError, ValueError):
                every = True
    return sorted(ports), every


def firewall_lines(lines: list[str], literal: bool = False) -> list[str]:
    """The loaded rules as comparable lines, each with where it is (an nft
    table and chain or set, an iptables table), so the same rule added to
    another chain is a change; volatile parts, comments and blank lines left
    out, spaces collapsed; a line repeated in one place numbered.

    nft prints a quoted comment as it is, newlines and all, so what follows
    one can read as a chain or set of its own, and it can't be read back
    reliably. When that shows (firewall_text_is_odd, or `literal`, from checking
    the text against the JSON), nothing is summarised or dropped, so what it hides shows as a
    change."""
    literal = literal or firewall_text_is_odd(lines)
    placed = _placed(lines, literal)
    # A set of fail2ban's that a compared rule uses is compared after all.
    used = {
        (table, name)
        for table, block, chain, text in placed
        if not (chain and _MANAGED_CHAIN.match(chain)) and not block.startswith("set ")
        for name in re.findall(r"@([\w.-]+)", text)
    }
    out: list[str] = []
    seen: dict[str, int] = {}
    for table, block, chain, text in placed:
        name = block.split(" ", 1)[1] if block.startswith("set ") else ""
        banned = (
            name
            and _BANNED_SET.match(name)
            and _BANNED_TABLE.match(table.rsplit(" ", 1)[-1])
            and (table, name) not in used
        )
        # A fail2ban chain's settings (its hook, priority, policy) are compared: they don't
        # change while fail2ban runs, and moved they stop its bans (decision 7).
        settings = bool(chain and F2B_CHAIN.match(chain) and text.startswith("type "))
        # The rule fail2ban's nftables action writes in its own table doesn't change with its
        # bans: compared, so its going shows (decision 10).
        settings = settings or bool(
            chain
            and F2B_CHAIN.match(chain)
            and _BANNED_TABLE.match(table.rsplit(" ", 1)[-1])
            and _F2B_SET_RULE.fullmatch(text)
        )
        if not literal and not settings and (banned or (chain and _MANAGED_CHAIN.match(chain))):
            text = _MANAGED
        where = " / ".join(p for p in (table, block or (f"chain {chain}" if chain else "")) if p)
        key = f"[{where}] {text}" if where else text
        if text == _MANAGED and key in seen:
            continue
        seen[key] = seen.get(key, 0) + 1
        out.append(key if seen[key] == 1 else f"{key} #{seen[key]}")
    return out


# What the collector sends for a big set's elements: their number and hash.
_LARGE_SET = frozenset({"count", "sha256"})


def _steady(value: Any, kind: str = "") -> Any:
    """A parsed nft object without what changes while the rules don't:
    counters, quotas used, timeouts running down, last-used times, a big set's
    elements. (A named quota's limit is its `bytes`: kept.)"""
    if isinstance(value, list):
        return [_steady(item) for item in value]
    if not isinstance(value, dict):
        return value
    if set(value) == _LARGE_SET:
        return "[a large set: elements not compared]"
    gone = {"handle", "expires", "used", "used_unit", "packets", "last", "count"}
    if kind != "quota":
        gone.add("bytes")
    return {key: _steady(item) for key, item in value.items() if key not in gone}


def _set_uses(value: Any) -> Iterator[str]:
    """The sets a rule names: strings "@name", wherever they are."""
    if isinstance(value, str):
        if value.startswith("@"):
            yield value[1:]
    elif isinstance(value, list):
        for item in value:
            yield from _set_uses(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _set_uses(item)


def firewall_json_lines(lines: list[str]) -> list[str]:
    """`nft -j`'s objects, one a line, as comparable lines in the same form as
    firewall_lines: where each is, then what it says. Read as data, so nothing
    in a comment can pass for a chain or a set. A line that isn't an object is
    kept as it is, compared."""
    objects: list[tuple[str, dict[str, Any]]] = []
    out: list[str] = []
    for line in lines:
        try:
            parsed = json.loads(line)
            ((kind, body),) = parsed.items()
            # nft prints a mapping, and never one shaped as a big set's elements (which
            # _steady makes a string): either is kept as a line not read
            # (GHSA-jg55-443r-wj9p).
            if not isinstance(body, dict) or set(body) == _LARGE_SET:
                raise ValueError
        except (ValueError, AttributeError):
            if line.strip():
                out.append(f"[not read] {line.strip()}")
            continue
        if kind != "metainfo":
            objects.append((kind, body))
    used = {
        (body.get("family"), body.get("table"), name)
        for kind, body in objects
        if kind == "rule" and not _MANAGED_CHAIN.match(str(body.get("chain")))
        for name in _set_uses(body.get("expr"))
    }
    seen: dict[str, int] = {}
    for kind, body in objects:
        family, name = body.get("family"), body.get("name")
        elem = body.get("elem")
        if (
            kind in ("set", "map")
            and isinstance(elem, dict)
            and (family, body.get("table"), name) in used
            and not {"dynamic", "timeout"} & set(body.get("flags") or ())
        ):
            # A fixed list a compared rule uses (an allow-list, perhaps): its
            # hash is compared. One filled as it runs would change all the time.
            body = {**body, "elem": {"elements_sha256": elem.get("sha256")}}
        steady = _steady(body, kind)
        if kind == "table":
            # Its flags too: `dormant` switches off everything in it.
            where = f"{family} {name}"
            what = json.dumps(
                {k: v for k, v in steady.items() if k not in ("family", "name")}, sort_keys=True
            )
        else:
            table = f"{family} {body.get('table')}"
            chain = body.get("chain") if kind == "rule" else name
            where = f"{table} / {'chain' if kind in ('rule', 'chain') else kind} {chain}"
            what = {
                k: v for k, v in steady.items() if k not in ("family", "table", "name", "chain")
            }
            what = json.dumps(what, sort_keys=True)
            # Only a plain name: net.managed_chain must be able to read it back.
            managed = (
                kind in ("rule", "chain")
                and _MANAGED_CHAIN.match(str(chain))
                and _PLAIN_NAME.fullmatch(str(chain))
                and _PLAIN_NAME.fullmatch(str(body.get("table")))
            )
            banned = (
                kind == "set"
                and _BANNED_SET.match(str(name))
                and _BANNED_TABLE.match(str(body.get("table")))
                and _PLAIN_NAME.fullmatch(str(body.get("table")))
                and (family, body.get("table"), name) not in used
            )
            if (
                managed
                and kind == "rule"
                and _BANNED_TABLE.match(str(body.get("table")))
                and f2b_set_rule(body.get("expr"))
            ):
                managed = False  # fail2ban's own rule in its own table: compared (decision 10)
            if managed and kind == "chain" and F2B_CHAIN.match(str(chain)):
                # fail2ban's chain's settings are compared (decision 7), beside its summary.
                out.append(f"[{where}] settings {what}")
            if managed or banned:
                what = _MANAGED
        key = f"[{where}] {what}"
        if what == _MANAGED and key in seen:
            continue
        seen[key] = seen.get(key, 0) + 1
        out.append(key if seen[key] == 1 else f"{key} #{seen[key]}")
    return out


# Rules in fail2ban's chains that fail2ban doesn't write (plans/f2b-chain-rules-plan-2026-11-30.md,
# John, 2026-11-30). Its chains' rules stay summarised in the compared lines; what isn't its own
# is kept in the live part for net.f2b_chain_rule, whenever it is there (decision 2). fail2ban's
# own rules only test the packet, then reject, drop, log, or jump to another of its chains
# (decision 3); a return only as the bare rule ending its chain, or testing one source address
# or a set, and never a goto (decision 9): read with an allowlist, so anything not known is
# reported. An iptables extension older nft doesn't name (`{"xt": null}`) is read from the text
# listing's line in the same place, when the text can be trusted to line up (decision 8), and is
# otherwise left unjudged, a gap (decision 6). The rules fail2ban's nftables action writes in its
# own tables never change with its bans, so they're compared (decision 10).
F2B_CHAIN = re.compile(r"f2b-[\w.-]*", re.IGNORECASE)
_F2B_RULE_SHOWN = 300  # characters of a rule kept
# nft's JSON: statements that only test, or count, limit or log; the verdicts fail2ban gives.
_F2B_NFT_PLAIN = {"match", "limit", "counter", "log", "drop", "reject"}
# iptables extensions, by name: matches that only test, and the targets fail2ban gives
# (DROP and RETURN are verdicts of their own; ACCEPT is never fail2ban's).
_F2B_XT_MATCHES = {
    "comment", "multiport", "limit", "tcp", "udp", "icmp", "icmp6", "set", "conntrack",
    "state", "iprange",
}  # fmt: skip
_F2B_XT_TARGETS = {"REJECT", "LOG"}
# iptables-save's options that only test, each with one value.
_F2B_IPT_TESTS = {
    "-s", "--source", "-d", "--destination", "-p", "--protocol", "-i", "--in-interface",
    "-o", "--out-interface",
}  # fmt: skip
_F2B_IPT_JUMPS = {"-j", "--jump", "-g", "--goto"}
_F2B_PORTS = {"tcp", "udp", "sctp", "dccp", "multiport"}  # matches of a protocol and its ports
F2B_UNNAMED = "an iptables extension nft doesn't name"
_RETURN = "a return fail2ban doesn't write"
# What fail2ban's iptables rules read as in older nft's text (nft 1.0.2 translates each
# extension), once cleaned: a ban (an address, then reject or drop), or the rate-limited log.
_F2B_TEXT_LOG = re.compile(
    r'limit rate \d+/\w+(?: burst \d+ packets)? (?:counter )?log prefix "[^"\n]*"(?: level \w+)?'
)
_F2B_TEXT_OWN = re.compile(
    r"(?:ip6? saddr [0-9A-Fa-f.:]+(?:/\d+)? )?(?:counter )?"
    r"(?:reject(?: with [\w-]+(?: [\w-]+){0,2})?|drop)"
    r'|limit rate \d+/\w+(?: burst \d+ packets)? (?:counter )?log prefix "[^"\n]*"(?: level \w+)?'
)
# The rule fail2ban's nftables action writes in its own table, as nft's text has it, cleaned.
F2B_SET_RULE_TEXT = (
    r"(?:(?:tcp|udp|sctp|dccp) dport (?:\{ [\w, -]* \}|[\w,-]+) "
    r"|meta l4proto (?:\{ [\w, -]* \}|\w+) )?"
    r"ip6? saddr @addr6?-set-[\w.-]+ (?:counter )?"
    r"(?:reject(?: with [\w-]+(?: [\w-]+)?)?|drop|return)"
)
_F2B_SET_RULE = re.compile(F2B_SET_RULE_TEXT)


def _f2b_jump(target: Any) -> bool:
    return isinstance(target, str) and F2B_CHAIN.fullmatch(target) is not None


def _nft_test(body: Any, own_table: bool) -> str:
    """What a match tests: "source" (one address, or, in fail2ban's own table, its banned
    set: decision 11), "ports" (a protocol, its ports), or "other"."""
    if not isinstance(body, dict) or body.get("op") != "==":
        return "other"
    left, right = body.get("left"), body.get("right")
    payload = left.get("payload") if isinstance(left, dict) else None
    if isinstance(payload, dict):
        protocol, field = payload.get("protocol"), payload.get("field")
        if protocol in ("ip", "ip6") and field == "saddr":
            single = isinstance(right, str) and (
                _BANNED_SET.match(right[1:]) and own_table
                if right.startswith("@")
                else "/" not in right
            )
            return "source" if single else "other"
        if protocol in ("tcp", "udp", "sctp", "dccp") and field in ("dport", "sport"):
            return "ports"
        if (protocol, field) in (("ip", "protocol"), ("ip6", "nexthdr")):
            return "ports"
    if left == {"meta": {"key": "l4proto"}}:
        return "ports"
    return "other"


def _nft_bare_return(expr: Any) -> bool:
    return (
        isinstance(expr, list)
        and bool(expr)
        and expr[-1] == {"return": None}
        and all(isinstance(s, dict) and set(s) == {"counter"} for s in expr[:-1])
    )


def f2b_set_rule(expr: Any) -> bool:
    """The rule fail2ban's nftables action writes: its jail's ports or protocol, the source in
    its set, then reject, drop or return; counters aside, nothing else."""
    if not isinstance(expr, list) or not expr:
        return False
    *tests, verdict = [s for s in expr if not (isinstance(s, dict) and set(s) == {"counter"})]
    if not (
        isinstance(verdict, dict)
        and len(verdict) == 1
        and set(verdict) & {"reject", "drop", "return"}
    ):
        return False
    kinds = [
        _nft_test(s.get("match"), True) if isinstance(s, dict) and set(s) == {"match"} else "x"
        for s in tests
    ]
    sets = [
        s for s in tests
        if isinstance(s, dict) and isinstance(s.get("match"), dict)
        and str(s["match"].get("right")).startswith("@addr")
    ]  # fmt: skip
    return bool(sets) and all(k in ("source", "ports") for k in kinds)


def _f2b_nft_foreign(expr: Any, last: bool, own_table: bool = False) -> str | None:
    """Why a rule in nft's JSON isn't fail2ban's own (F2B_UNNAMED when all that's in doubt is
    an extension nft doesn't name), or None when it is."""
    if not isinstance(expr, list):
        return "not a list of statements"
    unnamed = False
    tests: set[str] = set()
    for statement in expr:
        if not isinstance(statement, dict) or len(statement) != 1:
            return "not a statement"
        ((kind, body),) = statement.items()
        if kind == "return":
            bare = not tests and not unnamed
            if not ((bare and last) or ("source" in tests and "other" not in tests)):
                return _RETURN
            continue
        if kind in _F2B_NFT_PLAIN:
            if kind == "match":
                tests.add(_nft_test(body, own_table))
            elif kind == "limit":
                tests.add("other")
            continue
        if kind == "jump":
            target = body.get("target") if isinstance(body, dict) else None
            if _f2b_jump(target):
                continue
            return f"jump {str(target)[:64]}"
        if kind == "xt":
            name, what = (
                (body.get("name"), body.get("type")) if isinstance(body, dict) else (None, None)
            )
            if name is None and what is None:
                unnamed = True
                continue
            if what == "match" and name in _F2B_XT_MATCHES:
                tests.add("ports" if name in _F2B_PORTS else "other")
                continue
            if what == "target" and name in _F2B_XT_TARGETS:
                continue
            return f"xt {str(what)[:16]} {str(name)[:64]}"
        if kind == "goto" and isinstance(body, dict):
            return f"goto {str(body.get('target'))[:64]}"
        return str(kind)[:64]
    return F2B_UNNAMED if unnamed else None


def _f2b_found(where: str, why: str, rule: str) -> dict[str, str]:
    return {"where": where[:200], "why": why, "rule": rule[:_F2B_RULE_SHOWN]}


# nft's named objects: what can open a block in a table, as its text and its JSON name them.
_NFT_OBJECTS = (
    "chain", "set", "map", "flowtable", "ct helper", "ct timeout", "ct expectation", "counter",
    "quota", "limit", "secmark", "synproxy",
)  # fmt: skip


def _f2b_text_rules(
    text: list[str] | None,
    objects: Counter[tuple[str, str, str]] | None = None,
    hooked: set[str] | None = None,
) -> dict[str, list[str]]:
    """The rules of fail2ban's chains in nft's text, cleaned, in order, by where they are.
    None unless the whole listing has nft's own shape (a table's line, its blocks' headers one
    tab in, their lines two tabs in, each closed where it opened), and only a chain whose every
    line is a plain rule line (one line each, no comment, no block, no quote but a log prefix's)
    is kept: a string printed raw (a match's argument with line breaks) always brings a quote,
    and can't add, hide, move or end a line there unseen. Every table and block the text
    opens must be one `objects` (from nft's JSON) has, as many times, so a line passing for a
    header can't close a chain early. None when the text is odd."""
    if not text or firewall_text_is_odd(text):
        return {}
    rules: dict[str, list[str]] = {}
    spoilt: set[str] = set()
    table = where = ""
    depth = 0
    opened: Counter[tuple[str, str, str]] = Counter()
    for raw in text:
        line = raw.rstrip("\n")
        if depth == 0:
            if not line.strip() or line.startswith("#"):
                continue  # between tables (newer nft's warning; a blank line)
            match = re.fullmatch(r"table (\S+ \S+) \{", line)
            if not match:
                return {}
            table, depth = match.group(1), 1
            opened[table, "table", ""] += 1
        elif depth == 1:
            if line == "}":
                table, depth = "", 0
            elif match := re.fullmatch(rf"\t({'|'.join(_NFT_OBJECTS)}) (\S+) \{{", line):
                depth, where = 2, ""
                opened[table, match.group(1), match.group(2).strip('"')] += 1
                if match.group(1) == "chain" and F2B_CHAIN.match(match.group(2)):
                    where = f"{table} / chain {match.group(2)}"
                    if where in rules:
                        spoilt.add(where)
                    rules[where] = []
            elif line and not re.fullmatch(r'\t(?:flags [\w, ]+|comment "[^"\n]*")', line):
                return {}  # a table's own flags and comment are all a table line may be
        elif line == "\t}":
            depth, where = 1, ""
        elif not line.startswith("\t\t"):
            return {}
        elif where:
            body = line[2:]
            plain = (
                body
                and not body.startswith(("\t", " "))
                and not body.endswith(("{", "}"))
                and "#" not in body
                and ('"' not in body or _F2B_TEXT_LOG.fullmatch(_firewall_clean(body)))
            )
            if not plain:
                spoilt.add(where)
            elif not (not rules[where] and body.startswith("type ") and where in (hooked or ())):
                rules[where].append(_firewall_clean(body))
    if depth or objects is None or opened != objects:
        return {}
    return {where: lines for where, lines in rules.items() if where not in spoilt}


def _f2b_pair_agrees(expr: Any, line: str) -> bool:
    """Whether a text line can be the JSON's rule: the same source tested (or none), a counter
    on both or neither, and the same verdict where the JSON names one."""
    source = _json_source(expr)
    if source is None or not (line.startswith(source + " ") if source else "saddr" not in line):
        return False
    statements = [s for s in expr if isinstance(s, dict)] if isinstance(expr, list) else []
    counted = any(set(s) == {"counter"} for s in statements)
    if counted != bool(re.search(r"(?:^| )counter(?: |$)", line)):
        return False
    verdict = statements[-1] if statements else {}
    for name in ("drop", "return", "accept"):
        if verdict == {name: None} and not line.endswith(" " + name) and line != name:
            return False
    for name in ("jump", "goto"):
        target = verdict.get(name) if isinstance(verdict.get(name), dict) else None
        if target is not None and not line.endswith(f"{name} {target.get('target')}"):
            return False
    if "reject" in verdict and " reject" not in f" {line}":
        return False
    return not re.search(r"\bxt (?:target|match)\b", line)


def _json_source(expr: Any) -> str | None:
    """The source address a rule in nft's JSON tests, as nft's text prints it ("ip saddr
    203.0.113.7"); "" when it tests none; None when that can't be told."""
    found = []
    for statement in expr if isinstance(expr, list) else ():
        match = statement.get("match") if isinstance(statement, dict) else None
        left = match.get("left") if isinstance(match, dict) else None
        payload = left.get("payload") if isinstance(left, dict) else None
        if isinstance(payload, dict) and payload.get("field") == "saddr":
            right = match.get("right")
            if isinstance(right, dict) and isinstance(right.get("prefix"), dict):
                right = f"{right['prefix'].get('addr')}/{right['prefix'].get('len')}"
            if match.get("op") != "==" or not isinstance(right, str):
                return None
            found.append(f"{payload.get('protocol')} saddr {right}")
    return found[0] if len(found) == 1 else ("" if not found else None)


def _chain_ends(where: list[str], bare: list[bool]) -> list[bool]:
    """For each rule, whether only bare returns follow it in its chain. In one
    pass from the end: a chain of many rules took time growing with the square
    of their number (GHSA-385g-frwq-wq4j)."""
    ends = [True] * len(where)
    rest: dict[str, bool] = {}  # each chain: whether every rule after this one is bare
    for at in range(len(where) - 1, -1, -1):
        ends[at] = rest.get(where[at], True)
        rest[where[at]] = ends[at] and bare[at]
    return ends


def f2b_chain_rules_json(
    lines: list[str], text: list[str] | None = None
) -> tuple[list[dict[str, str]], bool]:
    """Rules in fail2ban's chains, in `nft -j`'s objects one a line, that aren't its own (where
    each is, why, and its statements without counters' numbers), and whether the listing read
    as nft's whole: its metainfo found, and every line an object. `text`, nft's text listing,
    names what older nft's JSON leaves unnamed."""
    whole = bool(lines)
    metainfo = False
    rules: list[tuple[str, Any]] = []
    objects: Counter[tuple[str, str, str]] = Counter()
    hooked: set[str] = set()  # base chains, whose text starts with their `type …` line
    for line in lines:
        try:
            ((kind, body),) = json.loads(line).items()
        except (ValueError, AttributeError):
            whole = False  # kept, compared, by firewall_json_lines
            continue
        metainfo = metainfo or kind == "metainfo"
        if isinstance(body, dict) and kind == "table":
            objects[f"{body.get('family')} {body.get('name')}", "table", ""] += 1
        elif isinstance(body, dict) and kind in _NFT_OBJECTS:
            where = f"{body.get('family')} {body.get('table')}"
            objects[where, kind, str(body.get("name"))] += 1
            if kind == "chain" and body.get("hook"):
                hooked.add(f"{where} / chain {body.get('name')}")
        if kind != "rule" or not isinstance(body, dict):
            continue
        chain = body.get("chain")
        if isinstance(chain, str) and F2B_CHAIN.match(chain):
            rules.append((f"{body.get('family')} {body.get('table')} / chain {chain}", body))
    wheres = [where for where, _ in rules]
    ends = _chain_ends(wheres, [_nft_bare_return(body.get("expr")) for _, body in rules])
    # Each rule's place in its chain, and each chain's rules, counted once.
    by_chain: dict[str, list[Any]] = {}
    place = []
    for where, body in rules:
        place.append(len(by_chain.setdefault(where, [])))
        by_chain[where].append(body)
    # A chain is read from its text only when it has as many rules there as in the JSON and
    # every one of them agrees with its JSON rule: one that doesn't shows the two don't line up.
    paired = {
        where: lines
        for where, lines in _f2b_text_rules(text, objects, hooked).items()
        if len(lines) == len(by_chain.get(where, []))
        and all(
            _f2b_pair_agrees(body.get("expr"), lines[n])
            for n, body in enumerate(by_chain.get(where, []))
        )
    }
    found = []
    for at, (where, body) in enumerate(rules):
        own_table = bool(_BANNED_TABLE.match(str(body.get("table"))))
        why = _f2b_nft_foreign(body.get("expr"), ends[at], own_table)
        shown = json.dumps(_steady(body.get("expr")), sort_keys=True)
        if why == F2B_UNNAMED and where in paired:
            line = paired[where][place[at]]
            if _F2B_TEXT_OWN.fullmatch(line):
                continue
            why, shown = f"read from the text: {line[:80]}", line
        if why:
            found.append(_f2b_found(where, why, shown))
    return found, whole and metainfo


def _f2b_iptables_foreign(text: str, last: bool) -> str | None:
    """Why an iptables-save rule (`-A <chain> …`) isn't fail2ban's own, or None. Any doubt
    (quotes that don't close, two targets, an option not known, a value that reads as an
    option) is a reason. A target is read wherever `-j` or `-g` stands, so a value (a comment)
    can't hide one from the reading."""
    try:
        words = shlex.split(text)
    except ValueError:
        return "not read"
    jumps = [at for at, word in enumerate(words) if word in _F2B_IPT_JUMPS]
    if len(jumps) > 1:
        return "two targets"
    for at in jumps:
        target = words[at + 1] if at + 1 < len(words) else ""
        if not target:
            return "no target"
        if words[at] in ("-g", "--goto"):
            return f"goto {target[:64]}"
        if not (_f2b_jump(target) or target in _F2B_XT_TARGETS or target in ("DROP", "RETURN")):
            return f"jump {target[:64]}"
    end = jumps[0] if jumps else len(words)
    tests: set[str] = set()
    negated = False
    at = 2
    while at < end:
        word = words[at]
        if word == "!":
            negated, at = True, at + 1
            continue
        if word in ("-m", "--match"):
            name = words[at + 1] if at + 1 < end else ""
            if name not in _F2B_XT_MATCHES:
                return f"match {name[:64]}"
            if name != "comment":
                tests.add("ports" if name in _F2B_PORTS and not negated else "other")
            at += 2
        elif word in _F2B_IPT_TESTS:
            value = words[at + 1] if at + 1 < end else ""
            if not value or value.startswith("-"):
                return f"option {word} without a value"
            if word in ("-s", "--source"):
                single = "/" not in value or value.endswith(("/32", "/128"))
                tests.add("source" if single and not negated else "other")
            elif word in ("-p", "--protocol"):
                tests.add("ports" if not negated else "other")
            else:
                tests.add("other")
            at += 2
        elif word.startswith("--"):
            at += 1  # a match's option; its values follow
            if negated:
                tests.add("other")
            while at < end and not words[at].startswith("-") and words[at] != "!":
                at += 1
        else:
            return f"option {word[:64]}"
        negated = False
    if jumps and words[jumps[0] + 1] == "RETURN":
        bare = not tests
        if not ((bare and last) or ("source" in tests and "other" not in tests)):
            return _RETURN
    return None


def _ipt_bare_return(text: str) -> bool:
    return text.split()[2:] == ["-j", "RETURN"]


def f2b_chain_rules_iptables(lines: list[str]) -> list[dict[str, str]]:
    """Rules in fail2ban's chains, in iptables-save's text, that aren't its own."""
    rules = [
        (f"{table} / chain {chain}", text)
        for table, _, chain, text in _placed(lines, False)
        if text.startswith(("-A ", "-I ")) and F2B_CHAIN.match(chain)
    ]
    ends = _chain_ends([w for w, _ in rules], [_ipt_bare_return(t) for _, t in rules])
    found = []
    for at, (where, text) in enumerate(rules):
        why = _f2b_iptables_foreign(text, ends[at])
        if why:
            found.append(_f2b_found(where, why, text))
    return found


def remote_network(address: str) -> str | None:
    """A remote address's network (/24 for IPv4, /48 for IPv6); None for
    loopback, link-local and unspecified addresses."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return None
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    if parsed.is_loopback or parsed.is_link_local or parsed.is_unspecified:
        return None
    prefix = 24 if parsed.version == 4 else 48
    return str(ipaddress.ip_network(f"{parsed}/{prefix}", strict=False))


# Packages of which several versions are installed at once.
VERSIONED_PACKAGES = {
    "gpg-pubkey",
    "kernel",
    "kernel-core",
    "kernel-modules",
    "kernel-modules-core",
    "kernel-modules-extra",
    "kernel-devel",
    "kernel-uek",
    "installonlypkg",
}
# A start-up file that switches shell history off for everyone.
HISTORY_OFF = re.compile(
    r"^\s*(?:export\s+|declare\s+-x\s+|readonly\s+)?(?:unset\s+(?:-v\s+)?HISTFILE\b"
    r"|HISTFILE=[\"']?/dev/null[\"']?(?:\s|;|$)|HISTSIZE=[\"']?0[\"']?(?:\s|;|$)"
    r"|HISTFILESIZE=[\"']?0[\"']?(?:\s|;|$)|set\s+\+o\s+history\b)"
)
# Files a shell reads at start: only these can switch history off for users.
SHELL_STARTUP = re.compile(
    r"^/etc/(?:profile|profile\.d/.*|bash\.bashrc|bashrc|zsh/.*|zshrc|zprofile|environment)$"
)
LOGGING_SERVICES = {"auditd", "rsyslogd", "systemd-journald", "syslog-ng", "journald"}
SECURITY_AGENTS = {
    "fail2ban-server",
    "wazuh-agentd",
    "wazuh-modulesd",
    "ossec-agentd",
    "osqueryd",
    "falcon-sensor",
    "auditbeat",
    "crowdsec",
    "clamd",
    "ds_agent",
    "wdavdaemon",
    "s1-agent",
    "elastic-agent",
}
_INTERPRETER = re.compile(r"^(?:python[\d.]*|perl[\d.]*|ruby[\d.]*|node|bash|sh)$")


def _runs(process: dict[str, Any]) -> tuple[str, str]:
    """(name, path) of the file a process runs; for an interpreter, its
    script."""
    exe = str(process.get("exe") or "").removesuffix(" (deleted)")
    name = exe.rsplit("/", 1)[-1]
    if _INTERPRETER.match(name):
        args = str(process.get("cmdline") or "").split()
        script = next((a for a in args[1:] if not a.startswith("-")), "")
        if script.startswith("/"):
            return script.rsplit("/", 1)[-1], script
    return name, exe


_JOURNALD_DIRS = (
    "/etc/systemd/journald.conf.d/",
    "/run/systemd/journald.conf.d/",
    "/usr/lib/systemd/journald.conf.d/",
)


def journald_storage(settings: list[tuple[str, list[str]]]) -> str | None:
    """journald's effective Storage=, as systemd reads it: the main file
    (/etc over /usr/lib), then the *.conf drop-ins of all three folders in
    file-name order, a name in /etc masking it in /run and /usr/lib, and
    /run masking /usr/lib; the last setting wins."""
    by_path = dict(settings)
    main = next(
        (
            by_path[p]
            for p in ("/etc/systemd/journald.conf", "/usr/lib/systemd/journald.conf")
            if p in by_path
        ),
        [],
    )
    dropins: dict[str, list[str]] = {}
    for folder in reversed(_JOURNALD_DIRS):  # /usr/lib first, /etc last: it masks
        for path, lines in settings:
            name = path[len(folder) :]
            if path.startswith(folder) and name.endswith(".conf") and "/" not in name:
                dropins[name] = lines
    storage = None
    for lines in [main] + [dropins[n] for n in sorted(dropins)]:
        for line in lines:
            text = line.split("#", 1)[0].strip()
            if text.startswith("Storage="):
                storage = text.split("=", 1)[1].strip()
    return storage


# Records that mean some of a module's data is missing.
_GAPS = {
    "packages_pending",
    "package_history_pending",
    "site_php_partial",
    "malformed_header",
    "unreadable_file",
    "listing_truncated",
    "phase_time_limit",
    "incomplete_file",
    "not_examined",
    "directives_incomplete",
}


def _to_end(head: re.Pattern[str], line: str) -> tuple[str, ...] | None:
    r"""`head` at the line's start and then `\s*(.*?)\s*$`: head's groups and the value
    after it, without blanks at either end, or None where that pattern doesn't match
    (a line break left inside the value). Read as one pattern, a lazy value up to the
    blanks at the end retried them from each blank before a last word: a square of
    their number (GHSA-385g-frwq-wq4j)."""
    found = head.match(line)
    if found is None:
        return None
    value = line[found.end() :].strip()  # str's blanks are the pattern's \s
    return None if "\n" in value else (*found.groups(), value)


# PHP's ini files (decision D4: directive names and values; the collector
# sends no comments) and PHP-FPM pools' per-pool settings. Each a head for
# _to_end: the value follows it.
_INI_DIRECTIVE = re.compile(r"^\s*([A-Za-z0-9_.\[\]-]+)\s*=")
_INI_SECTION = re.compile(r"^\s*\[([^\]]*)\]\s*$")
_POOL_SETTING = re.compile(r"^\s*(php_(?:admin_)?(?:value|flag))\[([A-Za-z0-9_.-]+)\]\s*=")


# PHP-FPM's configuration: php-fpm.conf (which can hold pools itself) and
# every .conf under pool.d or php-fpm.d, however deep.
def _fpm_file(path: str) -> bool:
    r"""A PHP-FPM pool or main file, as `/(?:pool\.d|php-fpm\.d)/.+\.conf$|/php-fpm\.conf$`
    found it: that search took time growing with the square of a path with many
    pool.d parts (GHSA-385g-frwq-wq4j). `$` is the end or before a final line
    break; `.+` stops at a line break, so the folder must be after the last one
    before `.conf`, and its first place there leaves the most room for a name."""
    ends = [len(path)] + ([len(path) - 1] if path.endswith("\n") else [])
    for end in ends:
        head = path[:end]
        if head.endswith("/php-fpm.conf"):
            return True
        if not head.endswith(".conf"):
            continue
        name = head[: -len(".conf")]
        after = name.rfind("\n") + 1
        for folder in ("/pool.d/", "/php-fpm.d/"):
            at = name.find(folder, after)
            if at >= 0 and at + len(folder) < len(name):
                return True
    return False


_FPM_INCLUDE = re.compile(r"^\s*include\s*=")
# PHP settings a web server's own configuration sets: Apache's module
# (php_value, php_flag, php_admin_value, php_admin_flag), FastCGI
# parameters (nginx's fastcgi_param, Apache's SetEnv) that PHP-FPM applies
# per request, and PHP_INI_SCAN_DIR, which adds folders of ini files.
_SERVER_SETTING = re.compile(
    r"^\s*(php_(?:admin_)?(?:value|flag))\s+([A-Za-z0-9_.-]+)(?=\s)", re.IGNORECASE
)
_SERVER_PARAM = re.compile(
    r"\b(?:fastcgi_param|SetEnv|proxy_set_header)\s+(PHP_(?:ADMIN_)?VALUE)(?=\s)", re.IGNORECASE
)


def _server_param(text: str) -> tuple[str, str] | None:
    r"""A FastCGI parameter's PHP_VALUE or PHP_ADMIN_VALUE and its value, as
    `<_SERVER_PARAM>\s+"?(.*?)"?\s*;?\s*$` searched for them: the value after blanks
    and a quote, up to a quote, a semicolon and blanks at the end. Each of those ends
    is found once for the whole text, so a text with many parameters is read in time
    in step with its length (GHSA-385g-frwq-wq4j)."""
    end1 = len(text.rstrip())  # the value's end before blanks, ";", blanks, '"'
    end2 = end1 - 1 if text[end1 - 1 : end1] == ";" else end1
    end3 = len(text[:end2].rstrip())
    line_break = -1  # the first line break at or after a value's start
    for found in _SERVER_PARAM.finditer(text):
        start = found.end()
        while start < len(text) and text[start].isspace():
            start += 1  # a run of blanks after one parameter, read once
        start += text.startswith('"', start)
        if start >= end1:
            end = start  # nothing but blanks after it
        else:
            end = max(end3, start)
            end -= end > start and text[end - 1] == '"'
        if line_break < start:
            line_break = text.find("\n", start)
            line_break = len(text) if line_break < 0 else line_break
        if line_break >= end:  # no line break inside the value
            return found[1], text[start:end]
    return None


_SCAN_DIR = re.compile(r"\bPHP_INI_SCAN_DIR\b\s*[= ]\s*\"?([^\"\s;]*)", re.IGNORECASE)
# A site's own PHP settings, read in the web roots walked (plan 4.4c).
SITE_PHP_FILES = (".user.ini", ".htaccess")
_SITE_UNREAD = re.compile(r"^\[PHP_VALUE set by ([A-Za-z ]+): not read\]$")


def is_site_php(path: str) -> bool:
    return path.rsplit("/", 1)[-1] in SITE_PHP_FILES


_QUOTED_VALUE = re.compile(r'^"((?:[^"\\]|\\.)*)"|^\'([^\']*)\'')


def _ini_value(text: str) -> str:
    """A directive's value as PHP reads it: a quoted string up to its
    closing quote (a comment after it ignored), else up to a `;`."""
    quoted = _QUOTED_VALUE.match(text.strip())
    if quoted:
        return quoted.group(1) if quoted.group(1) is not None else quoted.group(2)
    return text.split(";", 1)[0].strip()


def is_php_config(path: str) -> bool:
    """A PHP ini file or PHP-FPM configuration file, as the collector reads them."""
    return bool(
        path == "/etc/php.ini"
        or (path.endswith(".ini") and path.startswith(("/etc/php", "/etc/opt/remi/")))
        or _fpm_file(path)
    )


def php_settings(
    path: str, lines: list[str], site: bool = False
) -> list[tuple[str, dict[str, Any]]]:
    """(item key, setting) for what PHP's settings depend on, in file order
    (`position`): each directive in an ini file, with its [section]; in
    PHP-FPM's configuration each pool ([name], kind `pool_header`), each
    pool's php_value / php_flag / php_admin_value / php_admin_flag (kind
    `pool`, `how` saying which) and each include (kind `include`); in a
    web server's configuration its own PHP settings (kind `server`) and
    any PHP_INI_SCAN_DIR (kind `scan_dir`). A site's .user.ini or
    .htaccess (`site`): its settings as kind `site`, `how` saying which
    (".user.ini", php_value…, PHP_VALUE). A setting given again is kept
    each time."""
    found: list[tuple[str, dict[str, Any]]] = []
    seen: dict[str, int] = {}

    def add(key: str, item: dict[str, Any]) -> None:
        seen[key] = seen.get(key, 0) + 1
        if seen[key] > 1:
            key = f"{key} #{seen[key]}"
        found.append((key, {"path": path, **item, "position": len(found)}))

    if site and path.endswith("/.user.ini"):
        for line in lines:
            # No [PATH=]/[HOST=] sections here: those are php.ini's alone.
            if not _INI_SECTION.match(line) and (directive := _to_end(_INI_DIRECTIVE, line)):
                name, value = directive[0], _ini_value(directive[1])
                add(f"{path}: {name}",
                    {"kind": "site", "how": ".user.ini", "name": name, "value": value})  # fmt: skip
    elif path.endswith(".ini") and not site:
        section = None
        for line in lines:
            if heading := _INI_SECTION.match(line):
                section = heading.group(1)
            elif directive := _to_end(_INI_DIRECTIVE, line):
                name, value = directive[0], _ini_value(directive[1])
                # [PATH=…] and [HOST=…] apply only there: keyed apart.
                scoped = section and section.upper().startswith(("PATH=", "HOST="))
                add(f"{path}{f' [{section}]' if scoped else ''}: {name}",
                    {"kind": "ini", "name": name, "value": value, "section": section})  # fmt: skip
    elif _fpm_file(path) and not site:
        pool = None
        for line in lines:
            if heading := _INI_SECTION.match(line):
                pool = heading.group(1)
                if pool.lower() != "global":
                    add(f"{path} [{pool}]", {"kind": "pool_header", "name": "", "section": pool})
            elif setting := _to_end(_POOL_SETTING, line):
                how, name, value = setting[0], setting[1], _ini_value(setting[2])
                add(f"{path} [{pool}]: {how} {name}",
                    {"kind": "pool", "how": how, "name": name, "value": value, "section": pool,
                     "admin": "admin" in how})  # fmt: skip
            elif include := _to_end(_FPM_INCLUDE, line):
                add(f"{path}: include", {"kind": "include", "name": "include",
                                         "value": _ini_value(include[0])})  # fmt: skip
    else:
        kind = "site" if site else "server"
        for line in lines:
            text = line.split("#", 1)[0]
            if site and (unread := _SITE_UNREAD.match(line)):
                # The collector named a directive setting PHP_VALUE some
                # other way (SetEnvIf, a rewrite's E= flag), not its values.
                how = unread.group(1)
                add(f"{path}: {how}", {"kind": "site_unread", "how": how, "name": "PHP_VALUE"})
            elif setting := _to_end(_SERVER_SETTING, text):
                how, name = setting[0].lower(), setting[1]
                value = _ini_value(setting[2])
                add(f"{path}: {how} {name}",
                    {"kind": kind, "how": how, "name": name, "value": value})  # fmt: skip
            elif param := _server_param(text):
                # PHP_VALUE "a=1\nb=2": each setting it holds.
                for pair in re.split(r"\\n|\n|;", param[1]):
                    name, sep, value = pair.partition("=")
                    if sep and name.strip():
                        add(f"{path}: {param[0].upper()} {name.strip()}",
                            {"kind": kind, "how": param[0].upper(),
                             "name": name.strip(), "value": _ini_value(value)})  # fmt: skip
            # Read when PHP starts, not per request: a site can't set it.
            if not site and (scan := _SCAN_DIR.search(text)):
                add(f"{path}: PHP_INI_SCAN_DIR", {"kind": "scan_dir", "name": "PHP_INI_SCAN_DIR",
                                                  "value": scan.group(1)})  # fmt: skip
    return found


# Why the collector leaves a path alone: a network drive, or one connected when it's looked at.
_MOUNT_REASONS = ("network_filesystem", "automount")


def under(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder.rstrip("/") + "/")


# Folders that are links into /usr on today's systems: a path through one is given as it was read,
# a mount point with the link followed.
_USR_LINKS = ("/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/")


def under_any(path: str, points: Container[str]) -> str | None:
    """The deepest of `points` that is `path` or a folder it is in."""
    for name in (path, "/usr" + path) if path.startswith(_USR_LINKS) else (path,):
        while name.startswith("/") and name != "/":
            if name in points:
                return name
            name = name.rpartition("/")[0]
    return None


def _gap_sections(module: str, name: str, data: dict[str, Any]) -> set[str] | None:
    """The sections a gap leaves incomplete, where a module feeds several,
    judged by what kind of record reported it; None: all of them (a gap
    in the module as a whole: an error, a summary cut short)."""
    if not name:
        return None
    path = data.get("path")
    if module == "accounts":
        if path not in ("/etc/passwd", "/etc/shadow", "/etc/group"):
            return {"shell_history"}  # home directories: only history comes from them
        return {"groups"} if path == "/etc/group" else {"accounts"}
    if module == "ssh":
        # Key files are reported with their account (or found through the
        # homes); everything else is sshd's own configuration.
        if name in ("homes", "authorized_keys_file") or "account" in data or "home" in data:
            return {"authorized_keys", "ssh_files"}
        return {"sshd_config", "ssh_files"}
    if module == "pam":
        # /etc/pam.d and pam.conf hold the lines; the module directories
        # (walked, or not examined) hold the module files.
        if name in ("config_dir", "source") or str(path or "").startswith("/etc/"):
            return {"pam_rules", "pam", "authselect"}
        if name == "vendor_dir" or str(path or "").startswith(("/usr/lib/pam.d", "/usr/etc/pam.d")):
            return {"pam_rules", "pam"}  # PAM's vendor folders hold lines too
        return {"pam"}
    if module == "web_logs":
        # Only its configuration is a section: logs and audit records are
        # coverage, reported there. A PHP ini or pool file not read whole
        # leaves PHP's settings incomplete too: an absent setting proves
        # nothing then.
        if not str(path or "").startswith("/etc/"):
            return set()
        php = is_php_config(str(path))
        return {"web_config", "web_served"} | ({"php_settings"} if php else set())
    if module == "mail" and str(path or "").startswith("/var/log/"):
        return set()  # a mail log: the coverage reports it, the settings are whole
    if module == "unusual_files":
        # A site's .user.ini or .htaccess not read, or not all of them:
        # PHP's settings are incomplete, the walk itself isn't.
        if name in ("site_php_partial", "site_php_missing") or (
            is_site_php(str(path or "")) and name in ("unreadable_file", "source")
        ):
            return {"php_settings"}
        walked = {"unusual_files", "web_files", "privileged_files"}
        if name == "phase_time_limit" and data.get("phase") == "web_roots":
            return walked | {"php_settings"}  # sites' files may not all be read
        return walked
    if module == "system_files":
        return {"privileged_files", "unowned_executables"}
    if module == "software":
        if data.get("section") in ("packages", "software_files", "global_packages"):
            if data["section"] == "software_files":
                return {"software_files", "package_sources"}  # pacman.conf is read there
            return {data["section"]}
        if name in ("packages_pending", "malformed_header") or path in (
            "/var/lib/dpkg/status",
            "/var/lib/pacman/local",
        ):
            return {"packages"}
        if (
            data.get("section") == "package_history"
            or name in ("package_history_absent", "package_history_pending")
            or path in ("package history", "/var/lib/dnf/history.sqlite")
            or str(path or "").startswith(("/var/log/dpkg.log", "/var/log/pacman.log"))
        ):
            return {"package_history"}
        return {"software_files"}
    if module == "network":
        if name in ("command_unavailable", "command_failed", "set_unterminated", "source") or (
            name == "not_examined" and path == "nft list ruleset"
        ):
            return {"firewall_rules"}
        if path == "/sys/class/net":
            return {"interfaces"}
        return {"network_files"}
    return None


@dataclass
class Section:
    items: dict[str, dict[str, Any]] = field(default_factory=dict)
    complete: bool = True
    gaps: list[str] = field(default_factory=list)

    def gap(self, why: str) -> None:
        self.complete = False
        if why not in self.gaps and len(self.gaps) < 20:
            self.gaps.append(why)


@dataclass
class Snapshot:
    meta: dict[str, Any]
    sections: dict[str, Section]
    # What was running at collection time (processes, sockets) and the
    # modules' summaries: read by the checks, never compared — it changes
    # by itself between any two runs.
    live: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "meta": self.meta,
            "sections": {
                name: {"complete": s.complete, "gaps": s.gaps, "items": s.items}
                for name, s in self.sections.items()
            },
            "live": self.live,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Snapshot:
        return cls(
            data["meta"],
            {
                name: Section(s["items"], s["complete"], s["gaps"])
                for name, s in data["sections"].items()
            },
            data.get("live") or {},
        )

    def items(self) -> int:
        return sum(len(s.items) for s in self.sections.values())


def _meta(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if k != "path"}


# kmod's lists of the device nodes this kernel's modules have, made again at each boot: a node
# only root can open, or a folder under /dev. Anything else in them is judged.
_KMOD_LISTS = ("/run/tmpfiles.d/static-nodes.conf", "/run/tmpfiles.d/kmod.conf")
_DEVICE_LINE = re.compile(
    r"(?:[cb]!?\s+/dev(?:/[A-Za-z0-9_-]+)+\s+0600|d\s+/dev(?:/[A-Za-z0-9_-]+)+\s+0755)"
    r"(?:\s+-){3}(?:\s+[-0-9:]+)?\s*"
)


def _forget_boot_facts(path: str, item: dict[str, Any]) -> None:
    """A file under /run is made again at every boot or service start (transient units,
    generators' output, systemd-resolved's stub-resolv.conf): its content, owner and mode
    matter, not its inode and times."""
    if path.startswith("/run/"):
        if item.get("hash_skipped") not in (None, "not a regular file"):
            return  # never hashed: its change time is all that tells of an edit
        # time_out_of_range: the collector's note that one of those times was unusual.
        for volatile in ("inode", "ctime", "mtime", "time_out_of_range"):
            item.pop(volatile, None)


# --- Text the collector sent ---------------------------------------------------------


def _without_comment(line: str) -> str:
    """A sudoers line up to its comment. `#` starts one, except in
    `#include`/`#includedir` and before digits (`#1000` is a user ID), and
    when escaped (`\\#`)."""
    for i, char in enumerate(line):
        if char != "#" or (i and line[i - 1] == "\\"):
            continue
        rest = line[i + 1 :]
        if rest[:1].isdigit() or (not line[:i].strip() and rest.startswith("include")):
            continue
        return line[:i]
    return line


def sudoers_lines(lines: list[str]) -> list[str]:
    """The lines sudo acts on: comments and blank lines dropped (but not
    `#include` or a `#UID` user), continuations joined, spaces collapsed.
    A comment ends at its line's end, backslash or not, as in sudo."""
    out: list[str] = []
    pending = ""
    for raw in lines:
        line = _without_comment(raw).rstrip()
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        line = (pending + line).strip()
        pending = ""
        if line:
            out.append(" ".join(line.split()))
    if pending.strip():
        out.append(" ".join(pending.split()))
    return out


# The characters Linux-PAM splits a configuration line on (_pam_StrTok).
PAM_SPACE = re.compile(r"[ \t\n]+")


RESOLV_CONF = "/etc/resolv.conf"
MAX_RESOLVER_LINES = 200  # glibc reads 3 servers and a few settings
_BLANKS = re.compile(r"[ \t]+")


def resolver_directives(lines: list[str]) -> list[str]:
    """resolv.conf's settings in order, as glibc's resolver reads the file: a line starting with
    ";" or "#" is a comment, one of only spaces and tabs nothing; its words split on spaces and
    tabs, and only those (glibc reads "nameserver 192.0.2.53\\r" or a vertical tab after the
    keyword as no setting at all: those stay as they are, so they show; #274's reviews). A line
    with leading blanks, which glibc doesn't read as a keyword, is kept as it is."""
    found = []
    for line in lines:
        if not line.strip(" \t") or line[:1] in (";", "#"):
            continue
        if line[:1] in (" ", "\t"):
            found.append(line.rstrip(" \t"))
        else:
            found.append(_BLANKS.sub(" ", line.strip(" \t")))
    return found


def pam_lines(lines: list[str]) -> list[str]:
    """PAM configuration lines as Linux-PAM reads them (_pam_assemble_line):
    a blank or comment-only line is skipped, even inside a continuation; a
    `#` ends the logical line there, before any backslash; a trailing
    backslash joins the next line; spaces, tabs and newlines collapsed."""
    out: list[str] = []
    pending = ""

    def emit(text: str) -> None:
        text = PAM_SPACE.sub(" ", text).strip(" ")
        if text:
            out.append(text)

    for raw in lines:
        line = raw.lstrip(" \t\n")
        if not line or line.startswith("#"):
            continue  # skipped: a continuation goes on past it
        if "#" in line:
            emit(pending + line.split("#", 1)[0])
            pending = ""
            continue
        line = line.rstrip(" \t\n")
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        emit(pending + line)
        pending = ""
    if pending:
        emit(pending)
    return out


# A keyword, then "=" or a blank, then its value (`\s*(?:=\s*|\s+)(.*?)\s*$` after it,
# read by _sshd_line in one pass: GHSA-385g-frwq-wq4j).
_SSHD_KEY = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]*)")


def _sshd_line(line: str) -> tuple[str, str] | None:
    found = _SSHD_KEY.match(line)
    if found is None:
        return None
    rest = line[found.end() :]
    after = rest.lstrip()
    if after.startswith("="):
        rest = after[1:]
    elif not rest[:1].isspace():
        return None
    value = rest.strip()
    return None if "\n" in value else (found[1], value)


def sshd_lines(lines: list[str]) -> list[tuple[str, str, str]]:
    """(Match block or "", keyword in lower case, value) for each sshd
    setting; a Match line opens a block for the rest of the file."""
    out = []
    block = ""
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _sshd_line(stripped)
        if not match:
            out.append((block, "?", " ".join(stripped.split())))
            continue
        key, value = match[0].lower(), " ".join(match[1].split())
        if key == "match":
            block = "" if value.lower() == "all" else value
        out.append((block, key, value))
    return out


# nginx's root and alias (and include, so the check sees configuration
# kept elsewhere), several to a line or inside a block on one line.
_NGINX_SERVED = re.compile(r"(?:^|[{;\s])(root|alias|include)\s+(\"[^\"]*\"|'[^']*'|[^\s;{}]+)\s*;")
# Apache's: the folder is the last argument (Alias's first is the URL).
# A head for _to_end: the arguments follow a blank.
_APACHE_SERVED = re.compile(
    r"^\s*(DocumentRoot|Alias|ScriptAlias|AliasMatch|ScriptAliasMatch|Include|IncludeOptional)"
    r"(?=\s)",
    re.I,
)


def _uncommented(line: str) -> str:
    """nginx's line up to a # outside quotes (root "/srv/a#b"; is a path)."""
    quote = ""
    for i, c in enumerate(line):
        if quote:
            quote = "" if c == quote else quote
        elif c in "\"'":
            quote = c
        elif c == "#":
            return line[:i]
    return line


def web_served(path: str, lines: list[str]) -> list[tuple[str, str]]:
    """(directive, folder as written) for each folder a web server's
    configuration file serves, and each file it includes. Folders with a
    variable, or relative to the server's own prefix, are kept as written:
    the check can't place them."""
    out = []
    nginx = path.startswith("/etc/nginx/")
    if not nginx and not path.startswith(("/etc/apache2/", "/etc/httpd/")):
        return out  # PHP-FPM's: it serves nothing itself
    for raw in lines:
        line = _uncommented(raw) if nginx else raw
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if nginx:
            found = [(m[1], m[2]) for m in _NGINX_SERVED.finditer(line)]
        else:
            match = _to_end(_APACHE_SERVED, line)
            try:
                args = shlex.split(match[1]) if match else []
            except ValueError:  # an unclosed quote
                args = match[1].split()
            found = [(match[0], args[-1])] if args else []
        out.extend((directive.lower(), folder.strip("\"'")) for directive, folder in found)
    return out


# --- Building one ----------------------------------------------------------------------------


class _Counted:
    """A SHA-256 that also counts the bytes it was given."""

    def __init__(self) -> None:
        self._hash = hashlib.sha256()
        self.bytes = 0

    def update(self, data: bytes) -> None:
        self._hash.update(data)
        self.bytes += len(data)

    def hexdigest(self) -> str:
        return self._hash.hexdigest()


class SnapshotBuilder:
    """A bundle walk consumer (checker.bundle.Consumer) that builds the
    snapshot; `finish` returns it once the walk is done."""

    def __init__(self) -> None:
        self._nft_text: list[str] = []
        self.sections: dict[str, Section] = {}
        self.manifest_data: Manifest | None = None
        self.trailer_data: Trailer | None = None
        self._text: dict[int, tuple[Any, list[str] | None]] = {}
        self._processes: dict[int, str] = {}
        self.live: dict[str, Any] = {"processes": [], "sockets": []}
        # What each search or file left out: for another reason, and for a mount (_settle_mounts)
        self._by_mounts: list[tuple[str, str, dict[str, Any], int, int]] = []
        self._sockets: list[dict[str, Any]] = []
        self._password: dict[str, dict[str, Any]] = {}
        self._gaps: dict[str, list[tuple[str, set[str] | None]]] = {}
        self._names: dict[str, dict[str, int]] = {}
        self._unread: list[tuple[str, dict[str, Any]]] = []
        self._site_php_read = False  # the collector said every web root's sites were read
        self._pacman_repositories = False  # pacman_repositories was sent
        # The pam module's listing came without saying whether authselect.conf is there (an
        # older collector); None: no listing came.
        self._authselect_unsaid: bool | None = None
        # Where /etc/pam.d's links lead: a file of authselect's that one leads to is a PAM
        # stack too, whatever else it is read as (#269's reviews).
        self._pam_linked: set[str] = set()
        self._pam_link_names: dict[str, list[str]] = {}  # where a /etc/pam.d link leads -> it
        self._pam_dir_real: str | None = None  # where /etc/pam.d really is, when it's a link
        self._resolver_files: set[str] = {RESOLV_CONF}  # it, or the file its link leads to
        self._settings: list[tuple[str, list[str]]] = []  # logging configuration text
        self._mail_text: list[tuple[str, list[str]]] = []  # mail configuration text
        self._mac: dict[str, Any] | None = None

    def section(self, name: str) -> Section:
        return self.sections.setdefault(name, Section())

    def _module_gap(self, module: str, why: str, name: str = "", data: Any = None) -> None:
        self._gaps.setdefault(module, []).append((why, _gap_sections(module, name, data or {})))

    def _unknown(self, record: Record) -> None:
        """A network record the outside port scan's check reads, set aside: what it would
        have said is unknown, which isn't the same as nothing (a missing IPVS record means no
        IPVS loaded)."""
        if record.module == "network" and record.name in ("ip_vs", "addresses", "firewall_loaded"):
            self.live[record.name] = {"unknown": True}

    def _set_aside(self, module: str, why: str, exc: Exception | None = None) -> None:
        """What wasn't read because it isn't as the collector sends it, or
        couldn't be read: a gap in all of its module's sections, and a note
        the coverage lists whether or not the module has a section
        (GHSA-96cr-658g-hm2c)."""
        if exc is not None and record_shapes.STRICT:
            raise exc
        if exc is None and record_shapes.STRICT_SHAPES:  # the tests: honest data fits
            raise ValueError(f"set aside: {module}: {why}")
        why = f"{module[:50]}: {why}"
        self._module_gap(module, why)
        notes = self.live.setdefault("set_aside", [])
        if why in notes:
            return
        if len(notes) < record_shapes.MAX_NOTES:
            notes.append(why)
            return
        counts = self.live.setdefault("set_aside_more", {})
        key = module if module in record_shapes.COLLECTOR_MODULES else "other"
        counts[key] = counts.get(key, 0) + 1

    # Consumer interface
    def manifest(self, manifest: Manifest) -> None:
        self.manifest_data = manifest

    def record(self, record: Record) -> None:
        # A record not as the collector sends it, or one that can't be read,
        # is a gap in what its module saw, not the end of the analysis, and
        # never reaches the checks (GHSA-96cr-658g-hm2c).
        field = misshapen(record.module, record.name, record.data)
        if field is not None:
            why = f"{record.name[:100]} record not as the collector sends it ({field[:50]})"
            self._set_aside(record.module, why)
            self._unknown(record)
            return
        try:
            self._record(record)
        except Exception as exc:  # noqa: BLE001 - recorded as a gap
            self._unknown(record)
            why = f"{record.name[:100]} record that couldn't be read ({type(exc).__name__})"
            self._set_aside(record.module, why, exc)

    def _record(self, record: Record) -> None:
        module, name, data = record.module, record.name, record.data
        if name == "unreadable_file" and module in _FILE_SECTIONS and data.get("path"):
            self._unread.append((module, data))  # settled once every file is listed
        elif name in _GAPS:
            where = data.get("path") or data.get("phase") or ""
            if name == "not_examined" and data.get("reason") in _MOUNT_REASONS:
                self._by_mounts.append((module, name, data, 0, 1))
            elif module == "processes" and where == "mounts":
                pass  # the table of mounts: in the summary too (_settle_mounts)
            else:
                self._module_gap(module, f"{name}: {where}", name, data)
        elif name == "walk_summary":
            if data.get("truncated"):
                self._module_gap(module, f"walk of {data.get('top')} cut short", name, data)
            skipped = data.get("not_descended") or {}
            by_mounts = 0
            # Walks of writable places cross into other filesystems by design
            # (DESIGN.md §8.6); anywhere else, a mount on top hides what's under it.
            deeper = skipped.get("depth") or 0
            if module != "unusual_files":
                # A network mount, or a folder that couldn't be listed (0.3.12 on).
                by_mounts = data.get("unseen_mounts") or 0  # 0.3.14 on
                deeper += max(0, (data.get("unseen") or 0) - by_mounts)
                by_mounts += skipped.get("other_filesystem") or 0
            if module == "system_files" and data.get("top") == "/boot" and "entered" in data:
                self.live["boot_disk_entered"] = bool(data["entered"])
            if deeper or by_mounts:
                self._by_mounts.append((module, name, data, deeper, by_mounts))
        elif name == "homes" and data.get("complete") is False:
            self._module_gap(module, "not every home directory was examined", name, data)
        elif data.get("truncated") is True and name in (
            "authorized_keys_file",
            "include_dir",
            "config_dir",
        ):
            self._module_gap(module, f"{name} cut short: {data.get('path')}", name, data)
        if (
            module == "pam"
            and name == "config_link"
            and isinstance(data.get("resolved"), str)
            and str(data.get("path") or "").startswith(PAM_SERVICE_PREFIXES)
        ):
            self._pam_linked.add(data["resolved"])  # a stack PAM reads through the link
            self._pam_link_names.setdefault(data["resolved"], []).append(data["path"])
        if module == "startup" and name == "system_commands":
            names = data.get("names")
            if isinstance(names, list):
                self.live["system_commands"] = {
                    "names": sorted({n for n in names if isinstance(n, str)}),
                    "truncated": bool(data.get("truncated")),
                }
        if (module, name) in (("startup", "home_startup_scope"), ("systemd", "systemd_scope")):
            files, dirs = data.get("files"), data.get("dirs")
            if isinstance(files, list) and isinstance(dirs, list):
                self.live[name] = {
                    "files": [f for f in files if isinstance(f, str)],
                    "dirs": [d for d in dirs if isinstance(d, str)],
                }
                system = data.get("system")
                if isinstance(system, list):  # from A.5c: the system's places too
                    self.live[name]["system"] = [
                        s for s in system if isinstance(s, str) and s.startswith("/")
                    ]
                if data.get("links") is True:
                    self.live[name]["links"] = True
        if module == "system_files" and name == "unowned_boot_files":
            paths = data.get("paths")
            if isinstance(paths, list):
                self.live["unowned_boot_files"] = {
                    "paths": [p for p in paths if isinstance(p, str)],
                    "complete": data.get("complete") is True,
                    **{
                        key: [p for p in data.get(key) or [] if isinstance(p, str)]
                        for key in ("linked", "linked_unowned")
                    },
                }
        if module == "systemd" and name == "unit_folder" and data.get("path"):
            # Each of whose systemd was told so, by which variable: one doesn't stand for another.
            uid = data.get("uid")
            whose = (
                "server" if data.get("system") else "every account" if uid in (None, -1) else uid
            )
            told = self.section("unit_folders").items.setdefault(data["path"], {"told": []})["told"]
            if [whose, data.get("variable")] not in told:
                told.append([whose, data.get("variable")])
        if module == "systemd" and name == "unit_folders_summary":
            self._unit_folders_summary(data)
        if module == "pam":
            self._pam_refusal(name, data)
        if (
            module == "network"
            and name == "config_link"
            and data.get("path") == RESOLV_CONF
            and isinstance(data.get("resolved"), str)
        ):
            self._resolver_files.add(data["resolved"])  # systemd-resolved's stub, say
        if module == "pam" and name == "config_dir":
            self._authselect_unsaid = "authselect_conf" not in data
            if isinstance(data.get("user_nsswitch"), bool):
                # Whether the operator's user-nsswitch.conf was there (P.5b); missing: an
                # older collector, which never looked.
                self.live["authselect_user_nsswitch"] = data["user_nsswitch"]
        handler = getattr(self, f"_on_{module}", None)
        if handler is not None:
            handler(name, data)
        if module in ("mail", "web_logs") and not str(data.get("path") or "").startswith("/etc/"):
            pass  # logs aren't configuration
        elif module in _FILE_SECTIONS and name in _FILE_RECORDS and data.get("path"):
            item = self.section(_FILE_SECTIONS[module]).items.setdefault(data["path"], {})
            item.update(_meta(data))
            item.setdefault("record", name)
            _forget_boot_facts(data["path"], item)

    def _unit_folders_summary(self, data: dict[str, Any]) -> None:
        self.live["unit_folders_sent"] = True
        section = self.section("unit_folders")
        if data.get("complete") is False:
            section.gap("more folders than this tool looks at")
        if data.get("unclear"):
            named = ", ".join(data["unclear"][:3])
            section.gap(f"which ones its settings name can't be told from {named}")
        if data.get("running") and (data.get("command") or {}).get("problem"):
            section.gap("systemd couldn't be asked which it uses")

    def _pam_refusal(self, name: str, data: dict[str, Any]) -> None:
        """/etc/pam.d, or a service's file in it (or what its link leads to), that the collector
        couldn't read whole: what PAM reads there is unseen (pam.changes' unexamined). Not a
        file that isn't there (a dangling link: PAM uses /etc/pam.d/other) or a directory."""
        where = str(data.get("path") or "")
        if name == "config_dir" and where == "/etc/pam.d":
            real = data.get("resolved")
            self._pam_dir_real = real if isinstance(real, str) and real.startswith("/") else None
        real_dir = self._pam_dir_real
        if real_dir and where.startswith(real_dir + "/"):
            where = "/etc/pam.d/" + where[len(real_dir) + 1 :]  # read in the folder it links to
        reason = str(data.get("reason") or "")
        if (
            name in ("config_dir", "vendor_dir")
            and where in PAM_SERVICE_DIRS
            and data.get("truncated")
        ):
            reason = "more entries than the collector lists"
        elif name == "vendor_dir" and data.get("present") is None:
            reason = reason or "not read"
        elif name == "not_examined":
            pass
        elif (
            name == "unreadable_file"
            and not data.get("error")
            and data.get("file_type") != "d"
            and "[Errno 2]" not in reason  # not there: PAM uses /etc/pam.conf or .../other
        ):
            pass
        else:
            return
        names = (
            [where] if where in PAM_SERVICE_DIRS or where.startswith(PAM_SERVICE_PREFIXES) else []
        )
        names += self._pam_link_names.get(where, [])
        refused = self.live.setdefault("pam_unexamined", {}) if names else {}
        for service in names:
            refused.setdefault(service, reason)  # the first reason says why (a link to X)

    def source_start(self, start: SourceStart) -> None:
        field = misshapen_meta(start.meta or {})
        if field is not None:  # set aside: its lines and end are ignored (GHSA-96cr-658g-hm2c)
            why = f"{start.name[:200]}: its facts not as the collector sends them ({field})"
            self._set_aside(start.module, why)
            return
        try:
            self._source_start(start)
        except Exception as exc:  # noqa: BLE001 - recorded as a gap
            self._source_failed(start, exc)

    def _source_failed(self, start: SourceStart, exc: Exception) -> None:
        self._text.pop(start.source_id, None)
        why = f"{start.name[:200]}: couldn't be read ({type(exc).__name__})"
        self._set_aside(start.module, why, exc)

    def _source_start(self, start: SourceStart) -> None:
        if start.kind == "command" and start.module == "network":
            # The firewall's loaded rules (nft, iptables-legacy-save).
            self._text[start.source_id] = ((start, _Counted()), [])
            return
        if start.kind == "file" and start.module == "unusual_files" and is_site_php(start.name):
            self._text[start.source_id] = ((start, _Counted()), [])
            return
        wanted = start.kind == "file" and start.module in _FILE_SECTIONS
        if start.module in ("mail", "web_logs") and not start.name.startswith("/etc/"):
            wanted = False  # a log, read for events
        lines: list[str] | None = (
            []
            if start.module
            in ("sudoers", "ssh", "pam", "startup", "logging_state", "mail", "web_logs")
            # authselect's generated files, nsswitch.conf among them (#250): kept in order
            or (start.module == "network" and start.name.startswith(AUTHSELECT_DIR))
            or (start.module == "network" and start.name in self._resolver_files)
            or (start.module == "systemd" and start.name in _KMOD_LISTS)
            else None
        )
        if wanted:
            self._text[start.source_id] = ((start, _Counted()), lines)

    def line(self, start: SourceStart, line: bytes) -> None:
        held = self._text.get(start.source_id)
        if held is None:
            return
        (_, digest), lines = held
        digest.update(line + b"\n")
        if lines is not None:
            lines.append(line.decode("utf-8", "replace"))

    def source_end(self, start: SourceStart, end: SourceEnd) -> None:
        masked = getattr(end, "masked", None) or {}
        try:
            self._close_text(start, cut=end.truncated, masked=any(masked.values()))
        except Exception as exc:  # noqa: BLE001 - recorded as a gap
            self._source_failed(start, exc)

    def source_cut(self, start: SourceStart) -> None:
        try:
            self._close_text(start, cut=True)
        except Exception as exc:  # noqa: BLE001 - recorded as a gap
            self._source_failed(start, exc)

    def error(self, error: Error) -> None:
        if error.module:
            self._module_gap(error.module, "error: " + error.message[:200])

    def trailer(self, trailer: Trailer) -> None:
        self.trailer_data = trailer

    def _f2b_chains(self, program: str, foreign: list[dict[str, str]], whole: bool) -> None:
        """What in fail2ban's chains isn't fail2ban's (net.f2b_chain_rule), and, when the
        listing was read whole, that its chains were checked in it."""
        sources = self.live.setdefault("f2b_chain_sources", [])
        if whole:
            sources.append(program)
        self.live.setdefault("f2b_chain_rules", []).extend(
            {"program": program, **rule} for rule in foreign
        )

    # Text sources
    def _close_text(self, start: SourceStart, cut: bool, masked: bool = False) -> None:
        held = self._text.pop(start.source_id, None)
        if held is None:
            return
        (_, digest), lines = held
        if start.kind == "command":
            words = start.name.split(" ")
            program = words[0].rsplit("/", 1)[-1]
            section = self.section("firewall_rules")
            if program == "nft" and "-j" in words:
                if cut:  # read in part proves nothing: the text listing has the rules
                    self.live["nft_json_unread"] = "output cut short"
                    try:  # what fail2ban doesn't write, in the part read, still counts
                        # Unpaired with the text: a JSON cut short can't vouch for it.
                        self._f2b_chains(NFT_JSON, f2b_chain_rules_json(lines or [])[0], False)
                    except (ValueError, TypeError, RecursionError):
                        pass
                    return
                try:
                    program, rules = NFT_JSON, firewall_json_lines(lines or [])
                    odd = nft_json_odd_strings(lines or [])
                    odd += nft_text_beyond_json(self._nft_text, lines or [])
                    # Text a comment may pass for structure in names nothing (decision 8).
                    text = None if odd else self._nft_text
                    foreign, whole = f2b_chain_rules_json(lines or [], text)
                except (ValueError, TypeError, RecursionError):
                    self.live["nft_json_unread"] = "not what nft gives"
                    return
                self._f2b_chains(program, foreign, whole)
                if odd:
                    # Seen in the data, whatever the text manages to look like.
                    self.live["nft_odd_comments"] = odd
                    for key in [k for k in section.items if k.startswith("nft: ")]:
                        del section.items[key]
                    for text in firewall_lines(self._nft_text, literal=True):
                        section.items[f"nft: {text}"] = {"program": "nft"}
            else:
                rules = firewall_lines(lines or [])
                if program in ("iptables-legacy-save", "ip6tables-legacy-save"):
                    self._f2b_chains(program, f2b_chain_rules_iptables(lines or []), not cut)
                if program == "nft":
                    self._nft_text = lines or []
                    if firewall_text_is_odd(self._nft_text):
                        self.live["nft_odd_comments"] = 1
            for text in rules:
                section.items[f"{program}: {text}"] = {"program": program}
            if program != NFT_JSON:  # the text listings have every rule: other software's too
                self._forwarding(program, lines or [], cut)
            if cut:
                self._module_gap("network", f"{program} output cut short", "source", {})
            return
        if start.module == "unusual_files":
            # A site's .user.ini or .htaccess: only its PHP lines were sent.
            settings = self.section("php_settings")
            for key, setting in php_settings(start.name, lines or [], site=True):
                settings.items[key] = setting
            if cut:
                where = {"path": start.name}
                self._module_gap(start.module, f"{start.name} cut short", "source", where)
            return
        section = _FILE_SECTIONS[start.module]
        item = self.section(section).items.setdefault(start.name, {})
        for key, value in (start.meta or {}).items():
            item.setdefault(key, value)
        _forget_boot_facts(start.name, item)  # the source's facts, not only the record's
        item["content_sha256"] = digest.hexdigest()
        # How many bytes that hash covers: the file's size only when its text is the file's
        # (nothing masked, a final newline), which the config files' check needs (#250).
        item["content_bytes"] = digest.bytes
        if masked:
            item["content_masked"] = True  # its text isn't the file's, whatever its length
        if cut:
            item["content_cut"] = True
            # A web server's file names its section by path, as its records do.
            where = {"path": start.name} if start.module == "web_logs" else {}
            self._module_gap(start.module, f"{start.name} cut short", "source", where)
        if lines is None:
            return
        if start.name in _KMOD_LISTS and not (cut or masked):
            root_s = item.get("uid") == 0 and re.fullmatch(r"0[0-7][045]{2}", str(item.get("mode")))
            item["devices_only"] = bool(root_s) and all(
                _DEVICE_LINE.fullmatch(t) for t in lines if t.strip()
            )
        if (
            start.module in ("pam", "network")
            and start.name.startswith(AUTHSELECT_DIR)
            and start.name != AUTHSELECT_CONF
        ):
            # A file authselect generated (#250), in order, so it can be compared with the
            # one its profile in the signed package makes: never compared itself (live). Not
            # kept (None) when it can't be trusted whole: cut, masked, past the limit, or read
            # twice with different text (a file swapped between two reads).
            kept = self.live.setdefault("authselect_text", {})
            whole = not cut and not masked and len(lines) <= MAX_AUTHSELECT_LINES
            text = list(lines) if whole else None
            if start.name in kept and kept[start.name] != text:
                text = None
            kept[start.name] = text
            if start.module == "network":
                return  # nsswitch.conf: the network module's lines were only for this
        if start.module == "network" and start.name in self._resolver_files:
            # The resolver's settings, as glibc reads them (DD.4): a rewrite that leaves them
            # as they were (NetworkManager's at a boot) isn't a change of where names resolve.
            # Not whole: cut, masked, too long, or bytes that weren't UTF-8 (read as U+FFFD, two
            # different ones would look the same).
            self.section("resolver").items[start.name] = {
                "directives": resolver_directives(lines[:MAX_RESOLVER_LINES]),
                "whole": not cut
                and not masked
                and len(lines) <= MAX_RESOLVER_LINES
                and not any("\ufffd" in x for x in lines),
            }
            return
        if start.module == "startup":
            if SHELL_STARTUP.match(start.name) and any(HISTORY_OFF.search(x) for x in lines):
                item["disables_history"] = True
            return
        if start.module == "logging_state":
            self._settings.append((start.name, lines))
            return
        if start.module == "mail":
            self._mail_text.append((start.name, lines))
            return
        if start.module == "web_logs":
            settings = self.section("php_settings")
            for key, setting in php_settings(start.name, lines):
                settings.items[key] = setting
            served = self.section("web_served")
            for directive, folder in web_served(start.name, lines):
                served.items[f"{start.name}: {directive} {folder}"] = {
                    "path": start.name,
                    "directive": directive,
                    "folder": folder,
                }
            return
        if start.module == "sudoers":
            rules = self.section("sudo_rules")
            # Keyed by text: a line moved within its file isn't a change; the
            # same line twice is one rule.
            # Their order is kept apart, in `live`: the last that applies wins (line_order).
            order = self._line_order("sudoers", start.name)
            for text in sudoers_lines(lines):
                rules.items[f"{start.name}: {text}"] = {"path": start.name}
                order.append(text)
        elif start.module == "pam" and start.name == AUTHSELECT_CONF:
            # Not PAM lines: the profile, then one feature a line (#250), read as authselect
            # reads it (a C string: to the first NUL; C's whitespace trimmed; blank and "#"
            # lines skipped). Its hash too, so any change of the file is a change here.
            text = "\n".join(lines).split("\x00", 1)[0]
            words = [w for w in (x.strip(" \t\n\v\f\r") for x in text.split("\n"))
                     if w and not w.startswith("#")]  # fmt: skip
            section = self.section("authselect")
            config = {
                "path": start.name,
                "profile": words[0] if words else None,
                "features": sorted(set(words[1:])),
                "sha256": item.get("content_sha256"),
            }
            if "config" in section.items and section.items["config"] != config:
                config["read_twice"] = True  # two reads, different: neither believed
            if words or "config" in section.items:
                section.items["config"] = config
        if start.module == "pam" and (
            start.name not in (AUTHSELECT_CONF, AUTHSELECT_USER_NSSWITCH)
            or start.name in self._pam_linked  # a pam.d link reads it as a stack
        ):
            # PAM lines; authselect's two files (its settings; nsswitch maps, P.5b) only when
            # a pam.d link leads to one, for PAM then reads it (#269's reviews).
            rules = self.section("pam_rules")
            order = self._line_order("pam", start.name)
            for text in pam_lines(lines):
                rules.items[f"{start.name}: {text}"] = {"path": start.name}
                order.append(text)
        elif start.module == "ssh":  # the others' lines were read above
            config = self.section("sshd_config")
            order = self._line_order("ssh", start.name)
            for block, key, value in sshd_lines(lines):
                order.append([block, key, value])
                where = f" [Match {block}]" if block else ""
                config.items[f"{start.name}{where}: {key} {value}"] = {
                    "path": start.name,
                    "match": block or None,
                    "keyword": key,
                    "value": value,
                }

    def _line_order(self, module: str, path: str) -> list:
        """An empty list for a file's lines in their order, kept in `live`: an added line moves
        every other, so it is compared by the checks that know what an order means."""
        order: list = []
        self.live.setdefault("line_order", {}).setdefault(module, {})[path] = order
        return order

    # Records, by module
    def _on_host_facts(self, name: str, data: dict[str, Any]) -> None:
        host = self.section("host").items
        if name == "os_release":
            host["os"] = {"id": data.get("ID"), "version_id": data.get("VERSION_ID")}
            if data.get("ID_LIKE") is not None:  # a derivative's family (30)
                host["os"]["id_like"] = data.get("ID_LIKE")
        elif name == "uname":
            host["kernel"] = {"release": data.get("release"), "machine": data.get("machine")}
        elif name == "machine_id":
            host["machine_id"] = {"value": data.get("machine_id")}
        elif name == "kernel_taint":
            host["kernel_taint"] = {"value": data.get("value")}
        elif name == "mandatory_access_control":
            host["mandatory_access_control"] = dict(data)
        elif name == "uptime":
            # Changes with every boot: seen, never compared (net.config's fail2ban table).
            self.live["boot"] = {k: data.get(k) for k in ("boot_time", "boot_id")}

    def _occurrence(self, kind: str, name: str) -> str:
        """The item key for the nth entry of a name: the system uses the
        first, so it keeps the plain name; later ones (a duplicate name is
        itself suspicious) are `name #2` and so on."""
        seen = self._names.setdefault(kind, {})
        seen[name] = seen.get(name, 0) + 1
        return name if seen[name] == 1 else f"{name} #{seen[name]}"

    def _on_accounts(self, name: str, data: dict[str, Any]) -> None:
        if name == "account" and data.get("name"):
            key = self._occurrence("account", data["name"])
            item = {k: data.get(k) for k in ("uid", "gid", "home", "shell", "password")}
            item.update(self._password.get(key, {}))
            self.section("accounts").items[key] = item
        elif name == "password_status" and data.get("name"):
            key = self._occurrence("password_status", data["name"])
            status = {f"shadow_{k}": v for k, v in data.items() if k not in ("name", "line")}
            self._password[key] = status
            account = self.section("accounts").items.get(key)
            if account is not None:
                account.update(status)
        elif name == "group" and data.get("name"):
            members = sorted(m for m in data.get("members") or [] if m)
            self.section("groups").items[self._occurrence("group", data["name"])] = {
                "gid": data.get("gid"),
                "members": members,
            }
        elif name == "shell_history" and data.get("path"):
            self.section("shell_history").items[data["path"]] = _meta(data)

    def _on_ssh(self, name: str, data: dict[str, Any]) -> None:
        if name == "authorized_key" and data.get("fingerprint"):
            owner = data.get("account") or data.get("home") or "?"
            key = f"{owner} {data['fingerprint']} {data.get('path')}"
            item = {k: v for k, v in data.items() if k != "line"}
            self.section("authorized_keys").items[key] = item

    def _on_sudoers(self, name: str, data: dict[str, Any]) -> None:
        pass  # files and include directories: see _FILE_RECORDS

    def _on_kernel_modules(self, name: str, data: dict[str, Any]) -> None:
        if name == "kernel_module" and data.get("name"):
            item = {k: data.get(k) for k in ("size", "taint", "sys_taint")}
            self.section("kernel_modules").items[data["name"]] = item
        elif name == "module_policy":
            self.section("host").items["module_policy"] = dict(data)

    def _on_package_verify(self, name: str, data: dict[str, Any]) -> None:
        if name == "package_service":
            where, lines, package = data.get("path"), data.get("lines"), data.get("package")
            services = self.live.setdefault("package_services", {})
            if (
                isinstance(where, str)
                and isinstance(package, str)
                and isinstance(lines, list)
                and all(isinstance(line, str) and len(line) <= 512 for line in lines[:100])
                and len(services) < MAX_PACKAGE_SERVICES
            ):
                if len(lines) <= 100:  # a line left out could change what the others say
                    services[where] = {"package": package, "lines": lines}
            return
        if name == "declared_state_file":
            where, lines, package = data.get("path"), data.get("lines"), data.get("package")
            states = self.live.setdefault("declared_states", {})
            kept = sum(len(s.get("lines") or []) for s in states.values())
            if not isinstance(where, str) or not where.startswith("/"):
                return
            if len(states) >= MAX_DECLARED_FILES:
                where, lines = "/", None  # more than the collector sends: as if one were unread
            entry: dict[str, Any] = {"package": package if isinstance(package, str) else None}
            if isinstance(lines, list) and data.get("unreadable") is None:
                kept_lines = [line for line in lines if isinstance(line, str) and len(line) <= 512]
                if len(kept_lines) != len(lines) or kept + len(lines) > MAX_DECLARED_LINES:
                    entry["unreadable"] = "a line left out"  # it may have taken a path
                else:
                    entry["lines"] = kept_lines
            else:
                entry["unreadable"] = str(data.get("unreadable") or "not sent")[:200]
            states[where] = entry
            return
        if name in ("package_file_changed", "conffile_changed") and data.get("path"):
            # rpm reports each difference apart (owner, then mode…): one item
            # per file holding all of them, in `results`.
            item = self.section("package_changes").items.setdefault(
                data["path"], {"configuration": name == "conffile_changed", "results": []}
            )
            for key, value in _meta(data).items():
                if key != "result":
                    item.setdefault(key, value)
            if data.get("result") not in item["results"]:
                item["results"].append(data.get("result"))
                item["results"].sort(key=str)
        elif name == "checksum_store" and data.get("path"):
            self.section("checksum_store").items[data["path"]] = _meta(data)
        elif name == "package_verify_summary":
            self.section("package_changes")
            if data.get("complete") is False:
                self._module_gap("package_verify", "not every package's files were checked")

    def _on_pam(self, name: str, data: dict[str, Any]) -> None:
        if name == "vendor_dir" and data.get("ostree"):
            self.live["pam_ostree_skip"] = True
        if name == "vendor_dir" and isinstance(data.get("path"), str):
            # The PAM folders looked in: a collector before this one looked only in /etc/pam.d.
            looked = self.live.setdefault("pam_dirs", ["/etc/pam.d"])
            if data["path"] not in looked:
                looked.append(data["path"])
            if data.get("truncated"):
                self._module_gap("pam", f"{data['path']} cut short", name, data)
            if data.get("present") is None:
                self._module_gap("pam", f"{data['path']} not read", name, data)
        if name == "pam_folder" and isinstance(data.get("path"), str):
            self.live.setdefault("pam_folders", {})[data["path"]] = {
                k: data.get(k) for k in ("mode", "uid", "gid", "access_list")
            }
        if name == "access_lists" and isinstance(data.get("paths"), list):
            self.live["pam_access_lists"] = [p for p in data["paths"] if isinstance(p, str)]
        if name == "module_dir_elsewhere" and isinstance(data.get("path"), str):
            found = self.live.setdefault("pam_dirs_elsewhere", {})
            if len(found) < 20:
                found[data["path"]] = str(data.get("target") or "")[:4096]

    def _on_system_files(self, name: str, data: dict[str, Any]) -> None:
        if name == "privileged_file" and data.get("path"):
            self.section("privileged_files").items[data["path"]] = _meta(data)
        elif name == "unowned_executable" and data.get("path"):
            self.section("unowned_executables").items[data["path"]] = _meta(data)
        elif name == "start_program" and data.get("path"):
            # Not when it was written: a start-up program is often put there again, the same.
            kept = ("sha256", "size", "settings", "packaged", "hash_skipped", "starts")
            self.section("start_programs").items[data["path"]] = {
                k: data[k] for k in kept if k in data
            }
        elif name == "start_programs_summary":
            kept = {k: data.get(k) for k in ("looked", "mounted", "compared")}
            self.live["start_programs"] = kept | {"complete": False}
        elif name == "start_programs_done":
            self.live.setdefault("start_programs", {})["complete"] = data.get("complete") is True
        elif name == "dbus_services":
            self.live["dbus_services"] = {k: data.get(k) for k in ("unowned", "complete")}
        elif name == "system_files_summary":
            self.live["system_files_summary"] = data
        elif name in _OWNER_RECORDS and isinstance(data.get("path"), str):
            # Who the server says owns each PAM module (#189), or each config and start-up
            # file the checks read (#250): only used to find the distribution's package, so
            # kept in live and never compared. An older collector sends no summary, and then
            # the owners count as unknown.
            key, limit = _OWNER_RECORDS[name]
            owners = self.live.setdefault(key, {"complete": False, "owners": {}})
            listed = owners["owners"]
            if data.get("odd_owner") is True and len(listed) < limit and data["path"] not in listed:
                # Listed only under names dpkg and rpm never make (collector 0.1.5).
                listed[data["path"]] = {
                    "package": None,
                    "arch": None,
                    "several": False,
                    "odd": True,
                }
            elif (
                isinstance(data.get("package"), str)
                and len(listed) < limit
                and data["path"] not in listed
            ):
                listed[data["path"]] = {
                    "package": data["package"],
                    "arch": data.get("arch") if isinstance(data.get("arch"), str) else None,
                    "several": data.get("several") is True,
                }
                # Every package that lists it, when several do (collector 0.1.5).
                claims = [
                    {"package": c["package"],
                     "arch": c.get("arch") if isinstance(c.get("arch"), str) else None}
                    for c in (data.get("claims") if isinstance(data.get("claims"), list) else [])
                    [:MAX_CLAIMS]
                    if isinstance(c, dict) and isinstance(c.get("package"), str)
                ]  # fmt: skip
                if claims and listed[data["path"]]["several"]:
                    listed[data["path"]]["claims"] = claims
                    if data.get("claims_cut") is True:
                        listed[data["path"]]["claims_cut"] = True
            else:
                owners["dropped"] = owners.get("dropped", 0) + 1
        elif name in _OWNER_SUMMARIES:
            owners = self.live.setdefault(_OWNER_SUMMARIES[name], {"complete": False, "owners": {}})
            # Complete only as the collector says, and only if every record it counted came.
            owners["complete"] = (
                data.get("complete") is True
                and data.get("count") == len(owners["owners"])
                and not owners.get("dropped")
            )
            if data.get("cut") == "limit":
                owners["cut"] = "limit"  # more files than any system has
            problems = data.get("problems")
            if isinstance(problems, list):
                owners["problems"] = [str(p)[:200] for p in problems[:5]]
        if name == "system_files_summary" and data.get("truncated"):
            self._module_gap("system_files", f"cut short: {data.get('truncated_reason')}")

    def _web_walk(self, name: str, data: dict[str, Any]) -> None:
        # What the web roots' walks covered, for applications a pack judges by
        # their version folders (checker.packs.applications; plan A.2). Only a
        # collector that tags its web roots' walks (walks: "tagged") is read
        # this way: its later walks of the same folders (the privileged
        # search) aren't the web roots' own.
        if name == "web_roots" and isinstance(data.get("roots"), list):
            self.live["web_roots"] = [str(r) for r in data["roots"]][:64]
            if data.get("walks") == "tagged":
                self.live["web_walks"] = {}
        walks = self.live.get("web_walks")
        if walks is None:
            return
        place = str(data.get("place") or data.get("path") or "")
        if name == "walk_summary" and data.get("phase") == "web_roots" and place:
            first = data.get("first")
            walks[place] = {
                # Whole with nothing failed or refused on the way (seen_whole).
                "whole": data.get("whole") is True and data.get("seen_whole") is True,
                "first_whole": first.get("whole") is True if isinstance(first, dict) else None,
                "first_patterns": (
                    [str(p) for p in first.get("patterns") or []][:20]
                    if isinstance(first, dict) else []
                ),
                "levels_whole": (
                    first.get("levels_whole")
                    if isinstance(first, dict) and type(first.get("levels_whole")) is int
                    else None
                ),
            }  # fmt: skip
        elif name == "phase_time_limit" and data.get("phase") == "web_roots":
            self.live["web_time_limit"] = True
        elif (
            name in ("not_examined", "unreadable_file", "site_php_partial")
            and place in self.live.get("web_roots", [])
            and place not in walks
        ):
            # A web root refused, unreadable or never reached: not walked.
            walks[place] = {
                "whole": False, "first_whole": False, "first_patterns": [], "levels_whole": None,
            }  # fmt: skip

    def _on_unusual_files(self, name: str, data: dict[str, Any]) -> None:
        if name == "site_php":
            self._site_php_read = True
        self._web_walk(name, data)
        sections = {
            "unusual_file": "unusual_files",
            "web_file": "web_files",
            "privileged_file": "privileged_files",
        }
        if name in sections and data.get("path"):
            item = _meta(data)
            if name == "privileged_file":
                # Found outside the system directories; a file right in /
                # comes without a place.
                item.setdefault("place", "/")
            self.section(sections[name]).items[data["path"]] = item

    def _on_software(self, name: str, data: dict[str, Any]) -> None:
        if name == "package_history_absent":
            self.live["package_history_absent"] = True
            self._module_gap(
                "software", "no package history (dpkg's or pacman's log, or dnf's)", name, data
            )
        if name == "package" and data.get("name"):
            key = f"{data['name']} {data.get('arch') or ''}".strip()
            if data["name"] in VERSIONED_PACKAGES:
                # Several at once: rpm's imported keys (each a gpg-pubkey,
                # no architecture), kernels installed side by side.
                key = f"{key} {data.get('version')}"
            items = self.section("packages").items
            entry = {k: data.get(k) for k in ("manager", "version", "installed")}
            if key in items:
                # Two entries for one name and architecture (an interrupted
                # dnf, say): which version is installed isn't known (#189).
                entry["duplicate"] = True
            items[key] = entry
            if data.get("manager") == "pacman":
                # Which build is installed, and whether pacman checked its signature: kept out of
                # the package list, so a baseline from before doesn't show every package changed.
                built, validation = data.get("built"), data.get("validation")
                self.live.setdefault("package_builds", {})[key] = {
                    "built": built
                    if isinstance(built, int) and not isinstance(built, bool)
                    else None,
                    "validation": validation if isinstance(validation, str) else None,
                }
        elif name == "signing_key" and data.get("path"):
            self.section("software_files").items[data["path"]] = dict(
                _meta(data), record="signing_key"
            )
        elif name == "pacman_repositories":
            # Keyed by name: a repository's place in the order, and its own SigLevel lines
            # (pacman's [options] ones apply to every repository that has none).
            self._pacman_repositories = True
            section = self.section("package_sources")
            levels = data.get("sig_levels") or {}
            for position, repository in enumerate(data.get("order") or []):
                section.items[f"[{repository}]"] = {
                    "position": position,
                    "sig_level": levels.get(repository) or None,
                }
            # More repositories than were sent: any of them could stand above the ones that were.
            section.items["[options]"] = {
                "sig_level": levels.get("options") or None,
                "more": data.get("more") or 0,
            }
            if data.get("more"):
                section.gap(f"{data['more']} more of pacman's repositories not sent")
            if data.get("long_names"):
                section.gap(f"{data['long_names']} repository names cut at 256 characters")
        elif name == "global_package" and data.get("name"):
            self.section("global_packages").items[f"{data['kind']}: {data['name']}"] = {
                "version": data.get("version"),
                "where": data.get("where"),
            }

    def _on_logging_state(self, name: str, data: dict[str, Any]) -> None:
        if name == "log_file":
            self.live.setdefault("log_files", []).append(data)
        elif name == "log_manifest" and data.get("truncated"):
            # Not a gap of the compared sections: the listing is live data,
            # and the checks know not to read a missing log as deleted.
            self.live["log_manifest_truncated"] = True
        elif name == "audit_records":
            self.live["audit_records"] = data.get("lines") or []
            if data.get("truncated"):
                self._module_gap("logging_state", "audit records cut short", name, data)
        elif name == "mac_state":
            self._mac = data

    def _logging(self) -> None:
        """The compared state anti-forensics changes: SELinux's mode and
        configured mode, journald's storage, AppArmor's profiles, and which
        logging services and security agents are running (by the file they
        run)."""
        planned = self._planned()
        if "logging_state" not in planned:
            return
        section = self.section("logging")
        mac = self._mac or {}
        configured = None
        for path, lines in self._settings:
            if path == "/etc/selinux/config":
                for line in lines:
                    text = line.split("#", 1)[0].strip()
                    if text.startswith("SELINUX="):
                        configured = text.split("=", 1)[1].strip()
        storage = journald_storage(self._settings)
        section.items["selinux"] = {"mode": mac.get("selinux"), "configured": configured}
        section.items["journald"] = {"storage": storage or "auto (default)"}
        apparmor = mac.get("apparmor")
        if apparmor is not None:
            profiles = apparmor.get("profiles") or {}
            section.items["apparmor"] = {"loaded": True, "profiles": len(profiles)}
            for name, mode in profiles.items():
                section.items[f"apparmor: {name}"] = {"mode": mode}
        results = self.trailer_data.modules if self.trailer_data else {}
        listing = results.get("processes")
        if "processes" not in planned or listing is None or listing.status != "ok":
            # Without a full process listing, nothing can be said about what
            # runs: no service or agent items (the checks see `unknown`).
            section.items["services"] = {"known": False}
            return
        running: dict[str, set[str]] = {}
        for process in self.live.get("processes", []):
            if process.get("kernel_thread"):
                continue
            name, exe = _runs(process)
            if name in LOGGING_SERVICES | SECURITY_AGENTS:
                running.setdefault(name, set()).add(exe)
        for name, exes in sorted(running.items()):
            kind = "service" if name in LOGGING_SERVICES else "agent"
            # The file it runs: a copy of sleep named auditd in /dev/shm
            # changes it.
            section.items[f"{kind}: {name}"] = {"running": True, "exe": ", ".join(sorted(exes))}

    def _on_containers(self, name: str, data: dict[str, Any]) -> None:
        if name == "container" and data.get("name"):
            # By name: a redeploy replaces a container's ID, not what it is.
            key = f"{data.get('runtime')}: {data['name']}"
            mounts = data.get("mounts") or []
            item = {
                "image": data.get("image"),
                # A bind mount by host path; a volume (no host path) by where it goes.
                "mounts": sorted(
                    f"{m.get('source')} -> {m.get('destination')} ({'rw' if m.get('rw') else 'ro'})"
                    if m.get("source")
                    else f"{m.get('type') or 'volume'} -> {m.get('destination')}"
                    for m in mounts
                    if isinstance(m, dict)
                ),
                # Host paths it mounts, kept apart so a ":" in a destination
                # can't hide one.
                "mount_sources": sorted(
                    {m["source"] for m in mounts if isinstance(m, dict) and m.get("source")}
                ),
            }
            if "privileged" in data:  # its host configuration was read
                item.update(
                    {
                        "privileged": bool(data.get("privileged")),
                        "capabilities": sorted(set(data.get("capabilities") or [])),
                        "host_pid": bool(data.get("host_pid")),
                        "host_network": bool(data.get("host_network")),
                        "host_ipc": bool(data.get("host_ipc")),
                        "devices": sorted(d for d in data.get("devices") or [] if d),
                        "security_opt": sorted(data.get("security_opt") or []),
                    }
                )
            self.section("containers").items[key] = item
            # Its ID and running state: seen, not compared.
            self.live.setdefault("containers", []).append(data)
        elif name == "containers_summary":
            self.live["containers_summary"] = data
        elif name in ("containers_unreadable", "containers_cut"):
            self._module_gap("containers", f"{name}: {data.get('path')}", name, data)

    def _on_web_logs(self, name: str, data: dict[str, Any]) -> None:
        if name in (
            "web_logs_summary",
            "exec_records_summary",
            "exec_records_unavailable",
            "web_accounts",
        ):
            self.live[name] = data
            if name == "exec_records_summary" and data.get("truncated"):
                self._module_gap("web_logs", "audit log read cut short", name, {})

    def _on_login_records(self, name: str, data: dict[str, Any]) -> None:
        if name == "login_database" and data.get("path") == WTMPDB:
            self.live["login_database_unread"] = True

    def _on_mail(self, name: str, data: dict[str, Any]) -> None:
        if name == "mail_queue":
            self.live.setdefault("mail_queues", []).append(data)
            if data.get("cut") or data.get("errors"):
                self.live["mail_queue_incomplete"] = True
        elif name in ("mail_servers", "mail_log_summary", "mail_logs_withheld"):
            self.live[name] = data

    def _mail(self) -> None:
        """Postfix's and Exim's settings, one item each, by program and name."""
        if "mail" not in self._planned():
            return
        section = self.section("mail_config")
        for path, lines in self._mail_text:
            if path.endswith("/main.cf"):
                found = [(f"postfix: {n}", v) for n, v in postfix_settings(lines)]
            elif path.endswith("/master.cf"):
                found = [(f"postfix service: {n}", v) for n, v in postfix_services(lines)]
            elif "/exim" in path:
                found = [(f"exim: {n}", v) for n, v in exim_settings(path, lines)]
            else:
                continue
            for key, value in found:
                if key in section.items and section.items[key]["path"] != path:
                    key = f"{key} ({path})"
                section.items[key] = {"value": value, "path": path}

    def _on_network(self, name: str, data: dict[str, Any]) -> None:
        if name == "interface" and data.get("name"):
            # A container's veth pair is renamed with every restart: seen
            # (live), not compared.
            if not str(data["name"]).startswith("veth"):
                self.section("interfaces").items[data["name"]] = {
                    k: data.get(k)
                    for k in ("promiscuous", "state", "type", "bridge", "bridge_port", "master")
                }
            # Counters change all the time: seen, never compared.
            self.live.setdefault("interfaces", []).append(data)
        elif name == "routes":
            self.live.setdefault("routes", []).append(data)
        elif name == "addresses":
            # The server's own addresses: they come and go (DHCP, IPv6's temporary ones), so
            # seen, never compared. The outside port scan's check reads them.
            self.live["addresses"] = data
        elif name == "ip_vs":
            ports, every = ip_vs_ports(data.get("lines") or [])
            self.live["ip_vs"] = {
                "ports": ports,
                "all_ports": every,
                "truncated": data.get("truncated") is not False,
            }
        elif name == "firewall_loaded":
            self.live["firewall_loaded"] = data
        elif name == "fail2ban_log":
            # Which of fail2ban's logs were read, and from when its entries (events) are whole.
            # Anything not as the collector sends it reads as cut (net.config then can't rely on
            # it): never a missing `cut` taken for "not cut".
            files = data.get("files")
            complete = data.get("complete_from")
            self.live["fail2ban_log"] = {
                "files": [f for f in files if isinstance(f, str)][:64]
                if isinstance(files, list)
                else [],
                "complete_from": complete if isinstance(complete, str) else None,
                "cut": data.get("cut") is not False or not isinstance(files, list),
            }
        elif name == "fail2ban_db":
            # fail2ban's database: found and read, the newest ban it holds, and whether changes
            # may be waiting beside it. Anything not as the collector sends it reads as not read
            # (or pending): never a missing value taken for the reassuring one.
            newest = data.get("newest_ban")
            self.live["fail2ban_db"] = {
                "found": data.get("found") is True,
                "read": data.get("read") is True and (newest is None or isinstance(newest, str)),
                "pending": data.get("pending") is not False,
                "newest_ban": newest if isinstance(newest, str) else None,
            }
        elif name in ("command_unavailable", "command_failed", "set_unterminated"):
            self._module_gap(
                "network", f"{name}: {data.get('command')} {data.get('reason') or ''}", name, data
            )
            # A listing that failed may have sent part of its rules first: its forwarded ports
            # can't be relied on (the outside port scan's check).
            if name != "command_unavailable" and isinstance(data.get("command"), str):
                found = self.live.setdefault(
                    "forwarding",
                    {"ports": [], "all_ports": False, "rules": [], "listings": [], "cut": False},
                )
                found.setdefault("failed", []).append(data["command"][:60])
        elif name == "nft_json_unread":
            # Not a gap in the section: the text listing has the rules.
            self.live["nft_json_unread"] = str(data.get("reason"))[:200]
            sources = self.live.get("f2b_chain_sources")
            if isinstance(sources, list) and NFT_JSON in sources:
                sources.remove(NFT_JSON)  # fail2ban's chains weren't checked in it
            rules = self.section("firewall_rules").items
            for key in [k for k in rules if k.startswith(f"{NFT_JSON}: ")]:
                del rules[key]

    def _forwarding(self, program: str, lines: list[str], cut: bool) -> None:
        """The ports the firewall forwards, whichever listing names them (live, not compared):
        the outside port scan's check leaves them out."""
        found = self.live.setdefault(
            "forwarding",
            {"ports": [], "all_ports": False, "rules": [], "listings": [], "cut": False},
        )
        ranges, every, rules = forwarded_ports(lines)
        found["ports"] = sorted({tuple(r) for r in found["ports"]} | set(ranges))
        found["all_ports"] = found["all_ports"] or every
        found["rules"] = (found["rules"] + rules)[:FORWARDING_RULES_KEPT]
        found["listings"].append(program)
        found["cut"] = found["cut"] or cut

    def _on_processes(self, name: str, data: dict[str, Any]) -> None:
        if name in ("process", "hidden_process") and isinstance(data.get("pid"), int):
            self._processes[data["pid"]] = data.get("comm") or "?"
            self.live["processes"].append(dict(data, hidden=name == "hidden_process"))
        elif name == "socket":
            self._sockets.append(data)
            self.live["sockets"].append(data)
        elif name == "process_summary":
            self.live["process_summary"] = data
            if data.get("sockets_truncated"):
                self._module_gap("processes", "socket list cut short")
            if data.get("listing_complete") is False:
                self._module_gap("processes", "process list incomplete")
            if data.get("mounts_complete") is False and "system_mounts_complete" not in data:
                # 0.3.12 and 0.3.13. Later ones' is a finding itself (files.covered), as a gap
                # would make every finding about processes count for half.
                self._module_gap("processes", "mounts over processes' folders not all read")
        elif name == "system_mount" and data.get("point"):
            fields = ("point", "root", "fstype", "own", "loop", "auto", "mounts")
            items, key, n = self.section("mounts").items, data["point"], 1
            while key in items:  # two whose names are masked alike
                n += 1
                key = f"{data['point']} #{n}"
            items[key] = {k: data.get(k) for k in fields}
            if data.get("other"):  # a proc or sysfs that isn't the server's own
                items[key]["other"] = True

    # The end
    def _listeners(self) -> None:
        if not self._sockets and "processes" not in self._planned():
            return
        section = self.section("listeners")
        for sock in self._sockets:
            protocol = str(sock.get("protocol") or "?")
            remote = sock.get("remote") or []
            listening = (
                str(sock.get("state") or "").lower() == "listen"
                or (protocol.startswith("udp") and len(remote) == 2 and remote[1] == 0)
                or protocol.startswith(("raw", "packet"))
            )
            if not listening:
                continue
            local = sock.get("local")
            if protocol == "packet":  # no address: what it captures, and where
                where = "type={} ethertype={} interface={}".format(
                    sock.get("type"), sock.get("ethertype"), sock.get("interface")
                )
            elif isinstance(local, list) and len(local) == 2:
                where = f"{local[0]}:{local[1]}"
            else:
                where = str(local)
            key = f"{protocol} {where} netns={sock.get('netns')}"
            # Several sockets can share a key (SO_REUSEPORT, two sniffers on
            # one interface): one item holding all of their owners.
            item = section.items.setdefault(key, {"uids": [], "programs": [], "sockets": 0})
            item["sockets"] += 1
            item["uids"] = sorted(set(item["uids"]) | {sock.get("uid")}, key=str)
            programs = {self._processes.get(pid, "?") for pid in sock.get("pids") or []}
            item["programs"] = sorted(set(item["programs"]) | programs)

    def _peers(self) -> None:
        """Outgoing connections open at collection, by program and remote
        network (/24, /48) and port: a new destination is new for that
        program, not a new ephemeral address."""
        if not self._sockets and "processes" not in self._planned():
            return
        section = self.section("peers")
        # A connection accepted on one of the host's listening ports came in:
        # its remote port is the client's, not a destination.
        listening = {
            (str(s.get("protocol")), (s.get("local") or [None, None])[1], s.get("netns"))
            for s in self._sockets
            if str(s.get("state") or "").lower() == "listen"
        }
        for sock in self._sockets:
            local = sock.get("local") or [None, None]
            port = local[1] if len(local) == 2 else None
            if (str(sock.get("protocol")), port, sock.get("netns")) in listening:
                continue
            # Open connections only, held by a process: a closing socket
            # (TIME_WAIT and the like) has no owner and comes and goes.
            if str(sock.get("state") or "").lower() not in ("established", "syn_sent"):
                continue
            if not sock.get("pids"):
                continue
            protocol = str(sock.get("protocol") or "?")
            remote = sock.get("remote") or []
            if not protocol.startswith("tcp") or len(remote) != 2 or not remote[1]:
                continue
            if str(sock.get("state") or "").lower() == "listen":
                continue
            network = remote_network(str(remote[0]))
            if network is None:
                continue
            programs = sorted({self._processes.get(pid, "?") for pid in sock.get("pids") or []})
            for program in programs:
                key = f"{program} {network} port {remote[1]}"
                section.items.setdefault(key, {"program": program})
                # How many: changes all the time (pools, keep-alives), not compared.
                counts = self.live.setdefault("peer_connections", {})
                counts[key] = counts.get(key, 0) + 1

    def _planned(self) -> set[str]:
        return set(self.manifest_data.modules_planned) if self.manifest_data else set()

    def _settle_unread(self) -> None:
        """A file whose content wasn't read (refused: hard-linked, say — RHEL
        hard-links identical .pyc files) but which its walk still listed
        is marked on its item: its inode, size and times still show any
        change. The same goes for one that a listed link leads to, with its
        hash or its change time there. Only one not listed at all leaves its
        section incomplete."""
        behind = {
            (module, item.get("resolved"))
            for module in {module for module, _ in self._unread}
            for item in self.sections.get(_FILE_SECTIONS[module], Section()).items.values()
            if "target_sha256" in item or "target_ctime" in item
        }
        for module, data in self._unread:
            item = self.sections.get(_FILE_SECTIONS[module], Section()).items.get(data["path"])
            if module == "web_logs" and is_php_config(str(data["path"])):
                # Its settings weren't read, whatever its walk shows.
                self._module_gap(
                    module, f"unreadable_file: {data['path']}", "unreadable_file", data
                )
            if item is not None and "inode" in item:
                item["content_unread"] = data.get("reason") or "unreadable"
            elif (module, data["path"]) not in behind:
                self._module_gap(
                    module, f"unreadable_file: {data['path']}", "unreadable_file", data
                )

    def _finish_step(self, step: Any, modules: Any) -> None:
        """One of finish's steps over what the records left; one that fails
        is a gap in its modules, and the rest is finished (GHSA-96cr-658g-hm2c)."""
        try:
            step()
        except Exception as exc:  # noqa: BLE001 - recorded as a gap
            for module in modules:
                why = f"what it sent couldn't be put together ({type(exc).__name__})"
                self._set_aside(module, why, exc)

    def _settle_mounts(self) -> None:
        """What a search left out because something is mounted there. A gap would make every
        finding of its sections count for half, so that anyone with root could weaken the report
        with a mount. So the mount stands for itself (files.covered, which also says if the list of
        mounts wasn't read whole, and a note in the coverage), and only the findings under it can be
        doubted (doubt_under_mounts). An older collector didn't send mounts: a gap, as before."""
        summary = self.live.get("process_summary") or {}
        unread = summary.get("system_mounts_complete") is False  # a finding, so nothing is a gap
        points = {item["point"] for item in self.section("mounts").items.values()}
        for module, name, data, others, by_mounts in self._by_mounts:
            if name == "walk_summary":
                named = data.get("left_mounts") or []
                told = sum(under_any(where, points) is not None for where in named)
                if summary.get("system_mounts_complete"):
                    # Mounted, by what the search saw, but not by the kernel's list: hidden from
                    # it, or not there for long. A finding too, and no gap (John, 2027-01-01).
                    unlisted = [
                        where for where in data.get("left_system_mounts") or []
                        if under_any(where, points) is None
                    ]  # fmt: skip
                    told += len(unlisted)
                    self.live.setdefault("unlisted_mounts", []).extend(unlisted)
                left = others + (0 if unread else max(0, by_mounts - told))
                if left:
                    why = f"walk of {data.get('top')}: {left} directories not entered"
                    self._module_gap(module, why, name, data)
            elif not unread and under_any(str(data.get("path") or ""), points) is None:
                self._module_gap(module, f"{name}: {data.get('path') or ''}", name, data)

    def finish(self) -> Snapshot:
        self._finish_step(self._settle_unread, sorted(_FILE_SECTIONS))
        result = (self.trailer_data.modules if self.trailer_data else {}).get("unusual_files")
        if result is not None and result.status == "ok" and not self._site_php_read:
            # An older collector: no site's .user.ini or .htaccess was read.
            why = "sites' .user.ini and .htaccess weren't read (an older collector)"
            self._module_gap("unusual_files", why, "site_php_missing", {})
        if (
            not self._pacman_repositories
            and "/etc/pacman.conf" in self.section("software_files").items
        ):
            # An older collector: pacman.conf was read, its repositories weren't sent.
            self.section("package_sources").gap(
                "pacman's repositories weren't read (an older collector)"
            )
        if self._authselect_unsaid:
            # An older collector never looked for authselect.conf: absent here says nothing.
            self.section("authselect").gap("authselect.conf wasn't looked for (an older collector)")
        self._finish_step(self._settle_mounts, sorted({m for m, *_ in self._by_mounts}))
        self._finish_step(self._listeners, ["processes"])
        self._finish_step(self._peers, ["processes"])
        self._finish_step(self._logging, ["logging_state"])
        self._finish_step(self._mail, ["mail"])
        planned = self._planned()
        results = self.trailer_data.modules if self.trailer_data else {}
        unsent = {  # an older collector's: before 0.3.14
            "mounts": "system_mounts_complete" not in (self.live.get("process_summary") or {}),
            "unit_folders": "unit_folders_sent" not in self.live
            and "/run/user" not in ((self.live.get("systemd_scope") or {}).get("system") or []),
            "start_programs": "start_programs" not in self.live,
        }
        for section_name, (_, modules) in SECTIONS.items():
            if not any(m in planned for m in modules) or unsent.get(section_name):
                self.sections.pop(section_name, None)  # not collected this time
                continue
            section = self.section(section_name)
            for module in modules:
                if module not in planned:
                    section.gap(f"{module} not collected")
                    continue
                result = results.get(module)
                if self.trailer_data is None:
                    section.gap("the bundle ended before its trailer")
                elif result is None:
                    section.gap(f"{module} has no result")
                elif result.status != "ok":
                    section.gap(f"{module}: {result.status}")
                for why, sections in self._gaps.get(module, []):
                    if sections is None or section_name in sections:
                        section.gap(why)
        if self.live.get("start_programs", {}).get("complete") is False:
            if "start_programs" in self.sections:
                self.section("start_programs").gap("not every start-up program was looked at")
        manifest = self.manifest_data
        meta = {
            "snapshot_version": SNAPSHOT_VERSION,
            "collector_version": manifest.collector_version if manifest else None,
            "masking_version": manifest.masking_version if manifest else None,
            "host_time": manifest.started_at.isoformat() if manifest else None,
            "hostname": manifest.host.hostname if manifest else None,
            "modules_planned": sorted(planned),
            "full": FULL <= planned,
        }
        return Snapshot(meta, dict(sorted(self.sections.items())), self.live)


# --- Mail server settings (DESIGN.md §8.9) ------------------------------------------------------


def postfix_settings(lines: list[str]) -> list[tuple[str, str]]:
    """main.cf's `name = value` settings, continuation lines (starting with
    white space) joined; comment lines (starting with #) left out."""
    found: list[tuple[str, str]] = []
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[:1].isspace() and found:
            name, value = found[-1]
            found[-1] = (name, f"{value} {line.strip()}".strip())
            continue
        name, sep, value = line.partition("=")
        if sep and name.strip() and " " not in name.strip():
            found.append((name.strip(), value.strip()))
    return found


def postfix_services(lines: list[str]) -> list[tuple[str, str]]:
    """master.cf's services: ("service type", the rest of its definition)."""
    found: list[tuple[str, list[str]]] = []
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[:1].isspace() and found:
            found[-1][1].extend(line.split())
            continue
        words = line.split()
        if len(words) >= 2:
            found.append((f"{words[0]} {words[1]}", words[2:]))
    return [(name, " ".join(rest)) for name, rest in found]


_EXIM_DEBIAN = re.compile(r"^(dc_\w+)=(['\"]?)(.*)\2\s*$")
# Heads for _to_end: the value follows the "=".
_EXIM_LIST = re.compile(r"^\s*((?:host|domain|address|localpart)list)\s+(\w+)\s*=")
_EXIM_OPTION = re.compile(r"^\s*(route_list|route_data|local_interfaces|daemon_smtp_ports)\s*=")


def exim_settings(path: str, lines: list[str]) -> list[tuple[str, str]]:
    """Debian's update-exim4.conf.conf (dc_ settings), and from Exim's own
    configuration its named lists and the options naming relays, listening
    addresses and ports."""
    found = []
    for line in lines:
        if line.lstrip().startswith("#"):
            continue
        if path.endswith("update-exim4.conf.conf"):
            match = _EXIM_DEBIAN.match(line.strip())
            if match:
                found.append((match[1], match[3]))
            continue
        match = _to_end(_EXIM_LIST, line)
        if match:
            found.append((f"{match[0]} {match[1]}", match[2]))
            continue
        match = _to_end(_EXIM_OPTION, line)
        if match:
            found.append((match[0], match[1]))
    return found


# --- Comparing two ---------------------------------------------------------------------------


NFT_JSON = "nft-json"  # the program's name in a rule's key, read as JSON
NFT_JSON_STARTED = "started"
NFT_JSON_LOST = "lost"


def _has_nft_json(items: dict[str, Any]) -> bool:
    return any(k.startswith(f"{NFT_JSON}: ") for k in items)


def _has_nft_text(items: dict[str, Any]) -> bool:
    return any(k.startswith("nft: ") for k in items)


def read_without_json(snapshot: Snapshot | None) -> bool:
    """nftables rules this snapshot has as text, and not as JSON."""
    section = snapshot.sections.get("firewall_rules") if snapshot else None
    items = section.items if section else {}
    return _has_nft_text(items) and not _has_nft_json(items)


# The sections each masking version's change can alter, from the one before it: a newer
# version marks only these as not like-for-like against an older one, so one narrow change
# doesn't blind every masked section (removed PAM or sshd lines go unreported in a section
# that isn't comparable) until a new baseline. A version not listed: all of _MASKED.
MASKING_TOUCHED: dict[int, frozenset[str]] = {
    # /etc/nsswitch.conf's database lines no longer masked; sudo rules whose command specs
    # overlap (a runas list such as "(www-data,ALL:ALL)") no longer have text copied and the
    # command masked.
    7: frozenset({"network_files", "sudo_rules", "sudo_files"}),
    # nsswitch.conf's (and authselect's copies') commented-out database lines of known sources
    # no longer masked (P.5b).
    8: frozenset({"network_files"}),
}


def masking_touched(old: Any, new: Any) -> frozenset[str]:
    """The sections whose masked text may differ between two masking versions."""
    if old == new:
        return frozenset()
    if not (isinstance(old, int) and isinstance(new, int)):
        return frozenset(_MASKED)
    low, high = sorted((old, new))
    steps = range(low + 1, high + 1)
    if all(v in MASKING_TOUCHED for v in steps):
        return frozenset().union(*(MASKING_TOUCHED[v] for v in steps))
    return frozenset(_MASKED)


PAM_SCOPED = ("pam", "pam_rules")  # sections holding PAM files' facts and their lines
# Where Linux-PAM reads a service's file: /etc/pam.d, then its vendor folders.
PAM_SERVICE_DIRS = ("/etc/pam.d", "/usr/lib/pam.d", "/usr/etc/pam.d")
PAM_SERVICE_PREFIXES = tuple(d + "/" for d in PAM_SERVICE_DIRS)


def pam_dirs(snapshot: Snapshot) -> list[str]:
    looked = snapshot.live.get("pam_dirs")
    return [d for d in looked if isinstance(d, str)] if isinstance(looked, list) else ["/etc/pam.d"]


def _pam_first_looked(old: Snapshot, new: Snapshot, name: str, a: dict, b: dict):
    """A PAM folder only one of the two collections looked in (a collector before 24 never
    looked in /usr/lib/pam.d): what only that one holds there is neither added nor removed but
    named, first looked at (or no longer looked at), for the check to show. What both hold
    (one an older collector read through an /etc/pam.d link) is still compared (#285's
    review). A file there that is a link counts with the file it leads to."""
    only_new = [d for d in pam_dirs(new) if d not in pam_dirs(old)]
    only_old = [d for d in pam_dirs(old) if d not in pam_dirs(new)]
    if not only_new and not only_old:
        return a, b, None, None

    def scoped(side: Snapshot, dirs: list[str], other: Snapshot) -> set[str]:
        """The paths under those folders, and where a link there leads when nothing else
        reaches it: not inside a folder the other side looked in, and not where a link in a
        folder both looked in leads (an /etc/pam.d link to the same file). Either would make a
        change both can see read as first looked at (#285's re-reviews)."""
        files = (side.sections.get("pam") or Section({})).items
        theirs = tuple(d + "/" for d in pam_dirs(other))
        both = tuple(d + "/" for d in pam_dirs(side) if d in pam_dirs(other))
        shared = {
            item.get("resolved")
            for key, item in files.items()
            if key.startswith(both) and isinstance(item.get("resolved"), str)
        }
        found = set()
        for key, item in files.items():
            if any(key.startswith(d + "/") for d in dirs) and key not in shared:
                found.add(key)  # not one an /etc/pam.d link reaches: that one is compared
                target = item.get("resolved")
                if (
                    isinstance(target, str)
                    and not target.startswith(theirs)
                    and target not in shared
                ):
                    found.add(target)
        return found

    def where(key: str, item: dict) -> str:
        found = item.get("path") if name == "pam_rules" else key
        return found if isinstance(found, str) else key

    new_scope, old_scope = scoped(new, only_new, old), scoped(old, only_old, new)
    # By file: a file the other side read at all (an older collector through a link) is
    # compared whole, its new lines added.
    held_old = {where(k, v) for k, v in a.items()}
    held_new = {where(k, v) for k, v in b.items()}
    first = {
        k for k, v in b.items()
        if k not in a and where(k, v) in new_scope and where(k, v) not in held_old
    }  # fmt: skip
    gone = {
        k for k, v in a.items()
        if k not in b and where(k, v) in old_scope and where(k, v) not in held_new
    }  # fmt: skip
    first_named = sorted({where(k, b[k]) for k in first})
    gone_named = sorted({where(k, a[k]) for k in gone})
    a = {k: v for k, v in a.items() if k not in gone}
    b = {k: v for k, v in b.items() if k not in first}
    return a, b, first_named or None, gone_named or None


def _gaps(side: Section, snapshot: Snapshot, other: Snapshot) -> list[str]:
    """What the section misses. A collector before 0.3.12 left out the start-up disk mounted in
    /boot, on every server that has one. Its firmware reads FAT, which keeps no privileges, so
    where the other side's collector found it, that one folder is no reason to doubt a change."""
    if "boot_disk_entered" in snapshot.live or not other.live.get("boot_disk_entered"):
        return side.gaps
    return [gap for gap in side.gaps if gap != "walk of /boot: 1 directories not entered"]


def compare(old: Snapshot, new: Snapshot) -> dict[str, dict[str, Any]]:
    """Per section: items added, removed and changed (field by field), and
    whether the comparison can be trusted. A section incomplete on either
    side is still compared, but marked not comparable with the reasons:
    what is missing from it may only be missing from the collection."""
    out: dict[str, dict[str, Any]] = {}
    masked = masking_touched(old.meta.get("masking_version"), new.meta.get("masking_version"))
    for name in sorted(set(old.sections) | set(new.sections)):
        before, after = old.sections.get(name), new.sections.get(name)
        notes: list[str] = []
        if before is None or after is None:
            # A run limited to some modules: nothing to compare, nothing
            # removed or added.
            out[name] = {
                "added": {},
                "removed": {},
                "changed": {},
                "comparable": False,
                "notes": ["collected in only one of the two; not compared"],
            }
            continue
        for label, side, whole, other in (
            ("earlier", before, old, new),
            ("later", after, new, old),
        ):
            if gaps := _gaps(side, whole, other):
                notes.append(f"{label} incomplete: " + "; ".join(gaps[:3]))
        if name in masked:
            notes.append("masking changed between the two; text may differ without a change")
        a, b = before.items, after.items
        json_change = None
        if name == "firewall_rules":
            # The text and JSON readings are compared each with itself. One
            # present on one side only isn't its every rule changing.
            # (No JSON keys and no text ones is an empty ruleset, not either.)
            before_json, after_json = _has_nft_json(a), _has_nft_json(b)
            if before_json and not after_json and _has_nft_text(b):
                json_change = NFT_JSON_LOST
            elif after_json and not before_json and _has_nft_text(a):
                json_change = NFT_JSON_STARTED
            if json_change:
                a = {k: v for k, v in a.items() if not k.startswith(f"{NFT_JSON}: ")}
                b = {k: v for k, v in b.items() if not k.startswith(f"{NFT_JSON}: ")}
        first_looked = no_longer_looked = None
        if name in PAM_SCOPED:
            a, b, first_looked, no_longer_looked = _pam_first_looked(old, new, name, a, b)
        changed = {}
        for key in sorted(set(a) & set(b)):
            fields = {
                f: [a[key].get(f), b[key].get(f)]
                for f in sorted(set(a[key]) | set(b[key]))
                if a[key].get(f) != b[key].get(f)
            }
            if fields:
                changed[key] = fields
        result = {
            "added": {k: b[k] for k in sorted(set(b) - set(a))},
            "removed": {k: a[k] for k in sorted(set(a) - set(b))},
            "changed": changed,
            "comparable": not notes,
            "notes": notes,
        }
        if json_change:
            result["nft_json"] = json_change
        if first_looked:
            result["first_looked"] = first_looked
        if no_longer_looked:
            result["no_longer_looked"] = no_longer_looked
        if (
            result["added"]
            or result["removed"]
            or result["changed"]
            or notes
            or json_change
            or first_looked
            or no_longer_looked
        ):
            out[name] = result
    return out
