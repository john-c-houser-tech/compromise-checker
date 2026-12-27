"""Network and data transfer (DESIGN.md §8.8): new listeners and
destinations, the cloud metadata address, directory services reached from
web-server accounts, SSH tunnels, resolver and firewall changes, interfaces
in promiscuous mode, and weak signs of data leaving.

Connections are a sample: only those open when the collector looked.
Without firewall or proxy logs, transfer evidence is weak.

A process's name (`comm`) is whatever it says it is: who a process is, for
these checks, is the file it runs (`exe`, and for an interpreter, the
script it was given)."""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timedelta
from typing import Any

from checker.checks import COMPROMISE, Context, Finding, check, parse_time
from checker.checks.log_files import holds
from checker.checks.packaged import (
    NEW_VARIANT,
    VARIANT,
    config_result,
    explains,
    from_new_package,
    mode_put_back,
    unverified_note,
    updated,
)
from checker.checks.processes import own_processes
from checker.snapshot import (
    F2B_SET_RULE_TEXT,
    F2B_UNNAMED,
    NFT_JSON,
    NFT_JSON_LOST,
    NFT_JSON_STARTED,
    Snapshot,
    f2b_set_rule,
    read_without_json,
)

METADATA = {"169.254.169.254", "fd00:ec2::254"}
# Cloud agents that talk to the metadata service for a living, by the name
# of the file they run (or, run by an interpreter, of their script).
CLOUD_AGENTS = {
    "cloud-init",
    "amazon-ssm-agent",
    "ssm-agent-worker",
    "ssm-session-worker",
    "amazon-cloudwatch-agent",
    "ecs-agent",
    "google_guest_agent",
    "google_osconfig_agent",
    "otelopscol",
    "waagent",
    "walinuxagent",
    "qemu-ga",
    "droplet-agent",
    "do-agent",
    "oracle-cloud-agent",
    "aliyun-service",
}
INTERPRETERS = re.compile(r"^(?:python[\d.]*|perl[\d.]*|ruby[\d.]*|node|bash|sh)$")
# Tools anyone at a prompt uses: in a system directory, they still say
# nothing about being a legitimate agent.
GENERIC = re.compile(
    r"^(?:ba|da|z|k|c|tc|fi)?sh$|^python[\d.]*$|^perl[\d.]*$|^ruby[\d.]*$|^node$|^php[\d.]*$"
    r"|^(?:curl|wget|nc|ncat|netcat|socat|telnet|openssl|sleep|cat|dd|busybox|nohup|timeout"
    r"|env|setsid|runuser|su|sudo|script)$"
)
SYSTEM_DIRS = ("/usr/", "/opt/", "/snap/", "/bin/", "/sbin/", "/lib/")
# Directory services a web tier has no business reaching (§8.8 ★): SMB and
# WinRM high; LDAP and Kerberos medium, since web apps that log users in
# against a directory (Nextcloud, Moodle, Redmine…) use them all the time.
DIRECTORY_PORTS = {
    445: ("SMB", "high"),
    5985: ("WinRM", "high"),
    5986: ("WinRM", "high"),
    389: ("LDAP", "medium"),
    636: ("LDAPS", "medium"),
    3268: ("LDAP GC", "medium"),
    3269: ("LDAP GC", "medium"),
    88: ("Kerberos", "medium"),
}
WEB_USERS = {"www-data", "apache", "nginx", "httpd", "http", "lighttpd", "wwwrun"}  # http: Arch
TOR_PORTS = {9001, 9030}
CAPTURE_TOOLS = {
    "tcpdump",
    "dumpcap",
    "tshark",
    "wireshark",
    "suricata",
    "zeek",
    "snort",
    "ntopng",
    "darkstat",
    "iftop",
    "nethogs",
    "arpwatch",
    "keepalived",
}
DOWNLOADERS = {
    "curl",
    "wget",
    "scp",
    "sftp",
    "rsync",
    "rclone",
    "ftp",
    "lftp",
    "nc",
    "ncat",
    "socat",
    "aria2c",
}
ARCHIVE = re.compile(
    r"\.(?:zip|tar|tgz|tar\.gz|tar\.bz2|tar\.xz|tar\.zst|tbz2|txz|7z|rar|gz|xz|bz2|zst|lz4"
    r"|cpio|part)$"
)
LARGE_ARCHIVE = 50 * 1024 * 1024
# When an archive was written, for the data-leaving chain: its change time, which a program
# can't set back the way it can its modification time (the modification time when it's missing).
ARCHIVE_TIME = "ctime"
# Bridges for containers and VMs: what they "send" goes into the guests.
VIRTUAL_BRIDGES = re.compile(r"^(?:lo|docker\d*|br-|cni|cbr|virbr|lxdbr|podman|flannel|veth)")
# ssh's options that take an argument (man ssh), and those that forward.
SSH_ARG_OPTIONS = set("BbcDEeFIiJLlmOoPpRSWw")
SSH_FORWARDS = set("LRDWJ")
SSH_FORWARD_KEYS = {"localforward", "remoteforward", "dynamicforward", "proxyjump", "tunnel"}
X11_PORTS = range(6000, 6100)
OPEN_STATES = ("established", "syn_sent", "close_wait")
DOCUMENTATION = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


def _accounts_by_uid(context: Context) -> dict[int, str]:
    """Account names by UID. Where several share one, the first in
    /etc/passwd is the one the system names (root, not a second UID 0
    account added later)."""
    found: dict[int, tuple[float, str]] = {}
    for name, item in context.items("accounts").items():
        uid = item.get("uid")
        if not isinstance(uid, int):
            continue
        line = item.get("line") if isinstance(item.get("line"), int) else float("inf")
        if uid == 0 and name == "root":
            line = -1
        if uid not in found or line < found[uid][0]:
            found[uid] = (line, name.split(" ", 1)[0])
    return {uid: name for uid, (_, name) in found.items()}


def _processes(context: Context) -> dict[int, dict[str, Any]]:
    own = own_processes(context)
    return {
        p["pid"]: p
        for p in context.snapshot.live.get("processes", [])
        if isinstance(p.get("pid"), int) and p["pid"] not in own
    }


def _address(text: str):
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return None
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    return parsed


def _public(text: str) -> bool:
    """Public, or a documentation range: those never carry real traffic and
    stand in for public addresses in tests and in the golden cases."""
    parsed = _address(text)
    if parsed is None:
        return False
    return parsed.is_global or any(
        parsed.version == n.version and parsed in n for n in DOCUMENTATION
    )


def _open(sock: dict[str, Any]) -> bool:
    remote = sock.get("remote") or []
    return (
        str(sock.get("protocol") or "").startswith("tcp")
        and len(remote) == 2
        and bool(remote[1])
        and str(sock.get("state") or "").lower() in OPEN_STATES
    )


def _holders(sock, processes) -> list[dict[str, Any]]:
    """The processes holding a socket; when none is visible (gone, hidden,
    in another namespace), a stand-in carrying the socket's owner."""
    held = [processes[pid] for pid in sock.get("pids") or [] if pid in processes]
    if held:
        return held
    return [{"pid": None, "comm": "an unseen process", "uids": [sock.get("uid")] * 2}]


def _name(process: dict[str, Any]) -> str:
    return str(process.get("comm") or "?")


def _runs(process: dict[str, Any]) -> tuple[str, str]:
    """(the file it runs, its name): for an interpreter, the script it was
    given, so `python3 /usr/sbin/waagent` is waagent."""
    exe = str(process.get("exe") or "").removesuffix(" (deleted)")
    name = exe.rsplit("/", 1)[-1]
    if INTERPRETERS.match(name):
        args = str(process.get("cmdline") or "").split()
        script = next((a for a in args[1:] if not a.startswith("-")), "")
        if script.startswith("/"):
            return script, script.rsplit("/", 1)[-1]
    return exe, name


def _user(process, users) -> str:
    uids = process.get("uids") or []
    effective = uids[1] if len(uids) > 1 else (uids[0] if uids else None)
    return users.get(effective, str(effective))


# Tools that send through an ssh they start, which holds the socket (scp, sftp, rsync -e ssh).
OVER_SSH = {"scp", "sftp", "rsync"}


def _transfer_tool(process, processes) -> dict[str, Any] | None:
    """The transfer tool behind a socket's holder: the holder itself, or the
    scp, sftp or rsync whose ssh holds it."""
    name = _runs(process)[1]
    if name in DOWNLOADERS:
        return process
    if name == "ssh":
        parent = processes.get(process.get("ppid"))
        if parent is not None and _runs(parent)[1] in OVER_SSH:
            return parent
    return None


def _socket_finding(check_id, title, band, process, sock, users, variant=None):
    remote = sock.get("remote") or ["?", "?"]
    pid = process.get("pid")
    exe = str(process.get("exe") or "")
    user = _user(process, users)
    return Finding(
        check_id,
        title,
        COMPROMISE,
        band,
        f"{_name(process)} (pid {pid}, {user}{', ' + exe if exe else ''}): connected to"
        f" {remote[0]} port {remote[1]}, {sock.get('state')}",
        [f"address:{remote[0]}", f"account:{user}"]
        + ([f"pid:{pid}", f"program:{_name(process)}"] if pid is not None else [])
        + ([f"exe:{exe}"] if exe else []),
        [{"live": ["processes", pid]}] if pid is not None else [],
        process.get("start_time"),
        process.get("start_time"),
        variant=variant,
    )


def _without_netns(key: str) -> str:
    return key.rsplit(" netns=", 1)[0]


# Linux's default range for ports a program asks for without naming one
# (net.ipv4.ip_local_port_range).
EPHEMERAL_PORTS = range(32768, 61000)
# Programs known to listen on loopback at a random port each time they start, and the
# packaged file each runs from (package verification watches that file): containerd's
# streaming server for its CRI plugin.
RANDOM_PORT_PROGRAMS = {"containerd": frozenset({"/usr/bin/containerd"})}


def _random_local_port(key: str, item: dict[str, Any]) -> tuple[Any, ...] | None:
    """For one of RANDOM_PORT_PROGRAMS listening on a loopback address at a random port:
    who holds it and where, without the port, so its listener after a restart matches.
    None for any other listener, and for one whose owner wasn't seen."""
    programs = tuple(item.get("programs") or ())
    uids = tuple(item.get("uids") or ())
    if len(programs) != 1 or programs[0] not in RANDOM_PORT_PROGRAMS or not uids:
        return None
    protocol, where = (_without_netns(key).split(" ", 1) + [""])[:2]
    address, _, port = where.rpartition(":")
    parsed = _address(address.strip("[]"))
    if parsed is None or not parsed.is_loopback or not port.isdigit():
        return None
    if int(port) not in EPHEMERAL_PORTS:
        return None
    return (protocol, address, programs, uids)


def _runs_packaged(context: Context, key: str, program: str) -> bool:
    """Whether every process seen holding this listener now runs the program's packaged
    file: a process names itself, so the name alone could be anyone's."""
    address, _, port = _without_netns(key).split(" ", 1)[-1].rpartition(":")
    processes = _processes(context)
    held = [
        processes.get(pid)
        for sock in context.snapshot.live.get("sockets", [])
        if str(sock.get("state") or "").lower() == "listen"
        and [str(x) for x in sock.get("local") or []] == [address, port]
        for pid in sock.get("pids") or []
    ]
    return bool(held) and all(
        p is not None and str(p.get("exe") or "") in RANDOM_PORT_PROGRAMS[program] for p in held
    )


@check("net.listener", "New listening ports", needs_baseline=True)
def listeners(context: Context) -> list[Finding]:
    diff = context.changes("listeners")
    uncertain = context.uncertain("listeners")
    users = _accounts_by_uid(context)
    # A container restarted has a new network namespace: the same port in
    # another namespace isn't a new listener.
    gone = {_without_netns(k) for k in diff["removed"]}
    # A program listening on loopback at a random port (containerd's streaming server)
    # takes another at each start: the old one gone and a new one held by the same
    # program and account, on the same address, is that listener, not a new one.
    # Only a known program, seen running its packaged file, and each port gone stands for
    # one new port (a port gone that reappears in another namespace stands for none).
    moved: dict[tuple[Any, ...], int] = {}
    again = {_without_netns(k) for k in diff["added"]}
    for key, item in diff["removed"].items():
        if _without_netns(key) in again:
            continue
        if (holder := _random_local_port(key, item)) is not None:
            moved[holder] = moved.get(holder, 0) + 1
    findings = []
    for key, item in diff["added"].items():
        if _without_netns(key) in gone:
            continue
        holder = _random_local_port(key, item)
        if holder is not None and moved.get(holder) and _runs_packaged(context, key, holder[2][0]):
            moved[holder] -= 1
            continue
        where = _without_netns(key).split(" ", 1)[-1]
        local = where.rsplit(":", 1)[0] if ":" in where else where
        findings.append(
            Finding(
                "net.listener",
                "A new listening port",
                COMPROMISE,
                "low",
                f"{key}: {', '.join(item.get('programs') or ['?'])}",
                [f"program:{p}" for p in item.get("programs") or []]
                + ([f"address:{local}"] if _address(local) else [])
                + [f"account:{users.get(u, u)}" for u in item.get("uids") or []],
                [context.change_ref("listeners", key, "added")],
                new=context.new_since_previous("listeners", key),
                uncertain=uncertain,
            )
        )
    return findings


@check(
    "net.peer",
    "New outgoing destinations; Tor",
    needs_baseline=True,
    variants=("new_destination", "tor"),
)
def peers(context: Context) -> list[Finding]:
    diff = context.changes("peers")
    uncertain = context.uncertain("peers")
    findings = []
    for key, item in diff["added"].items():
        parts = key.split(" ")
        network = parts[1] if len(parts) > 1 else ""
        port = parts[-1]
        tor = item.get("program") == "tor"
        relay_port = port.isdigit() and int(port) in TOR_PORTS
        findings.append(
            Finding(
                "net.peer",
                "Tor in use" if tor else "A new outgoing destination",
                COMPROMISE,
                "medium" if tor else "low",
                f"{key} (open at collection"
                + ("; a Tor relay port" if relay_port and not tor else "")
                + ")",
                [f"program:{item.get('program')}"]
                + ([f"address:{network.split('/')[0]}"] if "/" in network else []),
                [context.change_ref("peers", key, "added")],
                new=context.new_since_previous("peers", key),
                uncertain=uncertain,
                variant="tor" if tor else "new_destination",
            )
        )
    return findings


@check("net.metadata", "The cloud metadata address reached by an unexpected program")
def metadata(context: Context) -> list[Finding]:
    """A known agent (by the file it runs, in a system directory) isn't
    reported; another root program in a system directory is low (an SDK
    using the instance's role does this), unless it is a shell, an
    interpreter given no script, or a generic tool (curl, nc, sleep…);
    anything else is medium."""
    processes, users = _processes(context), _accounts_by_uid(context)
    findings = []
    for sock in context.snapshot.live.get("sockets", []):
        remote = sock.get("remote") or []
        if not _open(sock) or str(_address(str(remote[0]))) not in METADATA:
            continue
        for process in _holders(sock, processes):
            path, name = _runs(process)
            in_system = path.startswith(SYSTEM_DIRS)
            if name in CLOUD_AGENTS and in_system:
                continue
            sdk_like = in_system and not GENERIC.match(name)
            band = "low" if sdk_like and _user(process, users) == "root" else "medium"
            findings.append(
                _socket_finding(
                    "net.metadata",
                    "A program other than the cloud agent reached the metadata address",
                    band,
                    process,
                    sock,
                    users,
                )
            )
    return findings


@check(
    "net.directory",
    "Directory services reached from a web-server account",
    variants=("smb_winrm", "ldap_kerberos"),
)
def directory(context: Context) -> list[Finding]:
    """★ A web worker reaching SMB or WinRM: the way from a web shell into a
    Windows domain (high). LDAP and Kerberos medium: web apps that log
    users in against a directory use them. Judged by the process's account,
    not a host role, so a domain-joined server's own lookups don't count."""
    processes, users = _processes(context), _accounts_by_uid(context)
    findings = []
    for sock in context.snapshot.live.get("sockets", []):
        remote = sock.get("remote") or []
        if not _open(sock) or remote[1] not in DIRECTORY_PORTS:
            continue
        service, band = DIRECTORY_PORTS[remote[1]]
        for process in _holders(sock, processes):
            if _user(process, users) not in WEB_USERS:
                continue
            findings.append(
                _socket_finding(
                    "net.directory",
                    f"A web-server account reached {service}",
                    band,
                    process,
                    sock,
                    users,
                    "smb_winrm" if band == "high" else "ldap_kerberos",
                )
            )
    return findings


def ssh_forwarding(cmdline: str) -> str | None:
    """The forwarding option an ssh command line uses, if any: parsed as ssh
    parses it, up to the destination (`ssh host ls -lR` forwards nothing)."""
    args = cmdline.split()[1:]
    i = 0
    while i < len(args):
        arg = args[i]
        if not arg.startswith("-") or arg in ("-", "--"):
            return None  # the destination: the rest is the remote command
        letters = arg[1:]
        for k, letter in enumerate(letters):
            if letter not in SSH_ARG_OPTIONS:
                continue
            attached = letters[k + 1 :]
            value = attached or (args[i + 1] if i + 1 < len(args) else "")
            if not attached:
                i += 1
            if letter in SSH_FORWARDS:
                return f"-{letter} {value}"
            if letter == "o":
                key = value.split("=", 1)[0].strip().split(" ")[0].lower()
                if key in SSH_FORWARD_KEYS:
                    return f"-o {value}"
            break
        i += 1
    return None


@check("net.tunnel", "SSH tunnels: forwarding clients and sessions holding listeners")
def tunnels(context: Context) -> list[Finding]:
    processes, users = _processes(context), _accounts_by_uid(context)
    findings = []
    for process in processes.values():
        path, name = _runs(process)
        cmdline = str(process.get("cmdline") or "")
        argv0 = cmdline.split(" ", 1)[0].rsplit("/", 1)[-1]
        if "ssh" not in (name, argv0, _name(process)):
            continue
        forwarding = ssh_forwarding(cmdline)
        if forwarding is None:
            continue
        user = _user(process, users)
        findings.append(
            Finding(
                "net.tunnel",
                "An SSH client forwarding ports (a tunnel)",
                COMPROMISE,
                "medium",
                f"ssh (pid {process.get('pid')}, {user}): {forwarding}; {cmdline[:160]}",
                [f"pid:{process.get('pid')}", "program:ssh", f"account:{user}"]
                + ([f"exe:{path}"] if path else []),
                [{"live": ["processes", process.get("pid")]}],
                process.get("start_time"),
                process.get("start_time"),
            )
        )
    # A remote forward (ssh -R into this host): an sshd session process,
    # not the listener itself, holding a listening socket. X11 forwarding
    # listens on loopback ports 6000+ too, and is left out.
    for sock in context.snapshot.live.get("sockets", []):
        if str(sock.get("state") or "").lower() != "listen":
            continue
        local = sock.get("local") or ["?", "?"]
        address = _address(str(local[0]))
        if address is not None and address.is_loopback and local[1] in X11_PORTS:
            continue
        for process in _holders(sock, processes):
            if _name(process) not in ("sshd", "sshd-session"):
                continue
            parent = processes.get(process.get("ppid"))
            if parent is None or _name(parent) not in ("sshd", "sshd-session"):
                continue  # the listener, not a session
            findings.append(
                Finding(
                    "net.tunnel",
                    "An SSH session listening on a port (a remote forward)",
                    COMPROMISE,
                    "medium",
                    f"sshd session (pid {process.get('pid')}) listening on {local[0]}"
                    f" port {local[1]}",
                    [f"pid:{process.get('pid')}", "program:sshd"],
                    [{"live": ["processes", process.get("pid")]}],
                    process.get("start_time"),
                    process.get("start_time"),
                )
            )
    return findings


# A resolv.conf rewrite can change these and nothing else of what the resolver reads.
_REWRITTEN = {"content_sha256", "sha256", "size", "content_bytes", "inode", "mtime", "ctime"}


def _only_dates(context: Context, path: str, fields: dict[str, Any] | None) -> bool:
    """A file or link whose dates or inode alone differ, as an update leaves it: Rocky's rpm
    sets /etc/nsswitch.conf's owner and mode again, and authselect makes the link of that name
    again. A file only when it was read whole with nothing masked, so its hash says it's the
    same; a link only where the file it leads to is collected, and so compared, too: of a link
    in a firewall folder to a file elsewhere, its own dates are all there is to see."""
    from checker.official import raw_hash

    if not fields or set(fields) - {"ctime", "mtime", "atime", "inode"}:
        return False
    item = context.items("network_files").get(path) or {}
    if item.get("type") == "l":
        there = item.get("resolved") in context.items("network_files")
        return there and isinstance(item.get("link_target"), str)
    digest, doubtful = raw_hash(item)
    return digest is not None and not doubtful


def _same_resolver(context: Context, path: str, fields: dict[str, Any] | None) -> bool:
    """A resolver file rewritten with the same settings, in the same order, read whole at the
    baseline and now (NetworkManager rewrites /etc/resolv.conf at a boot): no change of where
    names resolve. A mode or owner change, or any other, isn't this."""
    if not fields or not set(fields) <= _REWRITTEN:
        return False
    now = context.items("resolver").get(path)
    baseline = context.baseline_snapshot
    then = (baseline.sections.get("resolver") if baseline else None) or None
    then = then.items.get(path) if then is not None else None
    return (
        isinstance(now, dict)
        and isinstance(then, dict)
        and now.get("whole") is True
        and then.get("whole") is True
        and isinstance(now.get("directives"), list)
        and now.get("directives") == then.get("directives")
    )


# A line that only defines an nftables table or chain, accepting all (nft's text: "table ip
# raw {", "chain PREROUTING {", "type filter hook prerouting priority raw; policy accept;";
# its JSON: the table, or a chain object with no rule and no drop policy).
_FIREWALL_LINE = re.compile(r"(nft|nft-json): \[([^\]]*)\] (.*)")
_NFT_HEAD = re.compile(
    r"table \S+(?: \S+)? \{|chain \S+ \{"
    r"|type \w+ hook \w+(?: device \S+)? priority \S+; policy accept;"
)


def _definition(key: str) -> str | None:
    """The table or chain ("ip raw", "ip raw / chain PREROUTING") a line only defines, without
    a rule or a drop policy; None for anything else."""
    match = _FIREWALL_LINE.fullmatch(key)
    if match is None:
        return None
    program, where, body = match.groups()
    chain = " / chain " in where
    if " / " in where and not chain:
        return None  # a set, a map: what it holds may be what a rule uses
    if program == "nft":
        if _NFT_HEAD.fullmatch(body) is None or (chain != body.startswith(("chain ", "type "))):
            return None
        return where
    try:
        value = json.loads(body)
    except ValueError:
        return None
    if not isinstance(value, dict) or "expr" in value:
        return None
    if chain:
        return where if value.get("policy", "accept") == "accept" else None
    return where if value == {} else None


def _hooked(key: str) -> str | None:
    """The chain a line says is a base chain (one with a hook), accepting all; else None."""
    match = _FIREWALL_LINE.fullmatch(key)
    if match is None or " / chain " not in match.group(2):
        return None
    program, where, body = match.groups()
    if program == "nft":
        return where if body.startswith("type ") and _NFT_HEAD.fullmatch(body) else None
    try:
        value = json.loads(body)
    except ValueError:
        return None
    hooked = isinstance(value, dict) and "hook" in value and "expr" not in value
    return where if hooked and value.get("policy", "accept") == "accept" else None


class _FirewallIndex:
    """What the baseline's and this collection's firewall lines say of each table and chain,
    read once (a scan per changed line was quadratic on a big ruleset)."""

    def __init__(self, everywhere: set[str]):
        self.effect: set[str] = set()  # places holding a rule, a policy other than accept…
        self.tables_with_effect: set[str] = set()
        self.hooked: set[str] = set()  # base chains
        self.chains: dict[str, set[str]] = {}  # table -> its chains
        for key in everywhere:
            match = _FIREWALL_LINE.fullmatch(key)
            if match is None:
                continue
            place = match.group(2)
            table = place.split(" / ", 1)[0]
            if " / chain " in place:
                self.chains.setdefault(table, set()).add(place)
            if _hooked(key):
                self.hooked.add(place)
            if _definition(key) is None:
                self.effect.add(place)
                self.tables_with_effect.add(table)

    def no_effect(self, key: str) -> bool:
        """A line defining a base chain, or a table of only such chains, that holds no rule and
        accepts everything, at the baseline and now: its coming or going lets no traffic
        through and blocks none. Not a chain without a hook: one can only be jumped or gone to,
        and going to an empty one ends the caller's rules there."""
        where = _definition(key)
        if where is None:
            return False
        if " / chain " in where:
            return where in self.hooked and where not in self.effect
        return where not in self.tables_with_effect and all(
            chain in self.hooked for chain in self.chains.get(where, ())
        )


def _empty_chains(context: Context, how: str, lines: list[str]) -> Finding:
    places = sorted({_definition(k) for k in lines} - {None})
    shown = ", ".join(places[:5]) + (f" and {len(places) - 5} more" if len(places) > 5 else "")
    return Finding(
        "net.config",
        f"Empty firewall chains or tables {how} since the baseline",
        COMPROMISE,
        "low",
        f"{len(places)} with no rule in them and every packet accepted, so their being {how} "
        f"lets no traffic through and blocks none: {shown}"[:400],
        [],
        [context.change_ref("firewall_rules", key, how) for key in lines[:50]],
        new=any(context.new_since_previous("firewall_rules", k) for k in lines),
        uncertain=context.uncertain("firewall_rules"),
        variant="empty_chain",
        entities_complete=False,
    )


# fail2ban's nftables table, which it makes at its first ban, missing after a reboot
# (plans/f2b-table-after-reboot-plan-2026-11-30.md; John, 2026-11-30): only a reboot explains
# it, never a restart of fail2ban (decision 1), and only when fail2ban's own log shows it banned
# no one since the boot (decision 4). Every other removal stays the medium it was.
_F2B_TABLE = re.compile(r"(?:nft|nft-json): \[(\S+ f2b-[\w.-]*)(?: / [^\]]*)?\] ", re.IGNORECASE)
# What fail2ban's own table gives: the table, and its chains and sets, which the snapshot
# summarises, and, since plans/f2b-chain-rules-plan-2026-11-30.md, its chains' settings
# (decision 7) and the rule its nftables action writes (decision 10). Any other line in such a
# table (a rule of its own) is never explained.
_F2B_OWN = re.compile(
    r"nft: \[(\S+ \S+)\] table \1 \{|nft-json: \[\S+ \S+\] \{\}"
    r"|(?:nft|nft-json): \[\S+ \S+ / (?:chain|set) \S+\]"
    r" \(managed by other software: rules not compared\)"
    r"|nft: \[\S+ \S+ / chain f2b-[\w.-]*\] type [^\n]*"
    r"|nft-json: \[\S+ \S+ / chain f2b-[\w.-]*\] settings \{[^\n]*\}"
    rf"|nft: \[\S+ \S+ / chain f2b-[\w.-]*\] (?:{F2B_SET_RULE_TEXT})",
    re.IGNORECASE,
)
_F2B_OWN_JSON = re.compile(r"nft-json: \[\S+ \S+ / chain f2b-[\w.-]*\] (\{.*\})", re.IGNORECASE)


def _f2b_own(key: str) -> bool:
    """A line fail2ban's own table gives (_F2B_OWN), or the rule its nftables action writes,
    read from nft's JSON."""
    if _F2B_OWN.fullmatch(key):
        return True
    match = _F2B_OWN_JSON.fullmatch(key)
    try:
        rule = json.loads(match.group(1)) if match else None
    except ValueError:
        return False
    return isinstance(rule, dict) and set(rule) == {"expr"} and f2b_set_rule(rule["expr"])


F2B_SLACK = timedelta(seconds=5)  # times read two ways (a process's start, a log's line)
F2B_START_LINE = timedelta(minutes=2)  # from the process starting to its "Starting" line
F2B_LIVE_LOG = "/var/log/fail2ban.log"
# The live log renamed by one rotation, not compressed (logrotate's delaycompress), keeps its
# inode: `.1`, or a dateext name (`-20261130`, or with dashes, as a `dateformat` may give).
_F2B_RENAMED = re.compile(r"/var/log/fail2ban\.log(?:\.1|-\d[\d-]*)")
# Where fail2ban's server script is installed (a distribution's package; pip's): a process
# names itself, so `python3 /tmp/fail2ban-server` doesn't count.
F2B_SERVERS = {"/usr/bin/fail2ban-server", "/usr/local/bin/fail2ban-server"}
# Python's options that take no value (`#!/usr/bin/python3 -s`): any other option before the
# script (`-X x`, `-c`, `-m`) means it may not be the script that runs.
_PYTHON_FLAGS = re.compile(r"-[bBdEhiIOPqsSuvx]+")
# The system's own Python, which runs the packaged script: not a copy elsewhere, nor another
# interpreter given the script's name.
_F2B_PYTHON = re.compile(r"/usr(?:/local)?/bin/python3(?:\.\d+)?")
# Every fail2ban event that shows a ban could have been made (an action not known reads as one).
_F2B_BANS = ("fail2ban.ban", "fail2ban.restore_ban", "fail2ban.unknown")


def _f2b_table(key: str) -> str | None:
    """The nftables table ("inet f2b-table") a firewall line belongs to, when fail2ban's."""
    match = _F2B_TABLE.match(key)
    return match.group(1) if match else None


def _zoned(value: Any) -> datetime | None:
    """A time with its zone, or None: anything else (a number, no zone) can't be compared."""
    moment = parse_time(value) if isinstance(value, str) else None
    return moment if moment is not None and moment.tzinfo is not None else None


def _f2b_script(process: dict[str, Any]) -> str | None:
    """The script the system's Python runs, when nothing but value-less options come before it."""
    exe = str(process.get("exe") or "").removesuffix(" (deleted)")
    if not _F2B_PYTHON.fullmatch(exe):
        return None
    args = str(process.get("cmdline") or "").split()[1:]
    while args and _PYTHON_FLAGS.fullmatch(args[0]):
        args = args[1:]
    return args[0] if args else None


def _f2b_log_carries_on(context: Context) -> bool:
    """fail2ban's live log at the previous collection is still here, whole: the same file (its
    inode, and creation time where known) no smaller, or renamed by one rotation into an
    uncompressed copy, no smaller. Then it isn't one emptied since and still smaller, nor another
    in its place (John, 2026-11-30); one that has grown back past its old size can't be told.
    Anything else, or no previous collection to compare with, can't show that: a host collected
    rarely, or rotated more than once since, keeps the medium."""

    def log_files(snapshot: Any) -> dict[str, dict[str, Any]]:
        found = snapshot.live.get("log_files") if snapshot is not None else None
        if not isinstance(found, list):
            return {}
        return {
            f["path"]: f for f in found if isinstance(f, dict) and isinstance(f.get("path"), str)
        }

    def whole_file(entry: Any) -> bool:
        return (
            isinstance(entry, dict)
            and entry.get("type") == "f"
            and type(entry.get("inode")) is int
            and type(entry.get("size")) is int
        )

    then = log_files(context.previous_snapshot).get(F2B_LIVE_LOG)
    now = log_files(context.snapshot)
    if not whole_file(then) or not whole_file(now.get(F2B_LIVE_LOG)):
        return False
    return any(
        (path == F2B_LIVE_LOG or _F2B_RENAMED.fullmatch(path))
        and whole_file(entry)
        and holds(then, entry)
        for path, entry in now.items()
    )


def _f2b_after_reboot(context: Context, removed: list[str]) -> tuple[list[str], str | None, list]:
    """Of the removed lines, those of a table of fail2ban's that a reboot explains: (the lines,
    why, the evidence that shows it); ([], None, []) when nothing is explained.

    Explained only when all hold: the table is gone whole, and only its own lines went (the
    table, its summarised chains and sets); the host booted after every collection that saw it
    (a different boot id, where both have one); one fail2ban-server runs, from its packaged
    script, run by the system's Python, not hidden; fail2ban's live log was read, whole, from
    before the boot, and carries on from the previous collection's; since the boot it shows
    no ban (or restored ban, or anything it couldn't read) and one start only, this server's
    own (by its process id, at its start), with no stop after it; and fail2ban's database, read
    whole, holds no ban from the boot on."""
    tables = {t for t in map(_f2b_table, removed) if t}
    if not tables or any(_f2b_table(k) in tables for k in context.items("firewall_rules")):
        return [], None, []
    explained = [k for k in removed if _f2b_table(k) in tables]
    if not all(_f2b_own(k) for k in explained):
        return [], None, []
    boot_live = context.snapshot.live.get("boot")
    boot_live = boot_live if isinstance(boot_live, dict) else {}
    boot = _zoned(boot_live.get("boot_time"))
    if boot is None:
        return [], None, []
    for earlier in (context.baseline_snapshot, context.previous_snapshot):
        if earlier is None:
            continue
        section = earlier.sections.get("firewall_rules")
        if section is None or not any(_f2b_table(k) in tables for k in section.items):
            continue
        seen = _zoned(earlier.meta.get("host_time"))
        if seen is None or boot <= seen + F2B_SLACK:
            return [], None, []  # seen in this boot, or can't tell
        then = earlier.live.get("boot")
        then_id = then.get("boot_id") if isinstance(then, dict) else None
        if then_id and then_id == boot_live.get("boot_id"):
            return [], None, []  # the same boot: the clock moved, not the machine
    servers = [
        p
        for p in _processes(context).values()
        if _runs(p)[1] == "fail2ban-server" or p.get("comm") == "fail2ban-server"
    ]
    if len(servers) != 1 or servers[0].get("hidden"):
        return [], None, []
    server = servers[0]
    started = _zoned(server.get("start_time"))
    if _f2b_script(server) not in F2B_SERVERS or started is None or started < boot - F2B_SLACK:
        return [], None, []
    log = context.snapshot.live.get("fail2ban_log")
    if not isinstance(log, dict) or log.get("cut") is not False:
        return [], None, []
    complete = _zoned(log.get("complete_from"))
    files = log.get("files")
    if not isinstance(files, list) or F2B_LIVE_LOG not in files or complete is None:
        return [], None, []
    if complete > boot - F2B_SLACK:
        return [], None, []  # a ban could have come before the log begins
    if not _f2b_log_carries_on(context):
        return [], None, []
    # fail2ban's database, the second witness (decision 8): read, nothing waiting beside it, and
    # no ban it holds from the boot on. fail2ban records each ban there as well as in its log.
    db = context.snapshot.live.get("fail2ban_db")
    if not isinstance(db, dict) or db.get("read") is not True or db.get("pending") is not False:
        return [], None, []
    if db.get("newest_ban") is not None:
        newest = _zoned(db.get("newest_ban"))
        if newest is None or newest >= boot - F2B_SLACK:
            return [], None, []

    def since_boot(*kinds: str) -> list[tuple[int, Any]]:
        """These events from the boot on; one whose time can't be read counts too."""
        return [
            (i, e)
            for i, e in context.of(*kinds)
            if (t := _zoned(e.time)) is None or t >= boot - F2B_SLACK
        ]

    if since_boot(*_F2B_BANS):
        return [], None, []
    starts = since_boot("fail2ban.start")
    if len(starts) != 1:
        return [], None, []  # restarted since the boot, or this server's start not in its log
    index, start = starts[0]
    at = _zoned(start.time)
    if (
        start.fields.get("pid") != server.get("pid")
        or at is None
        or not started - F2B_SLACK <= at <= started + F2B_START_LINE
    ):
        return [], None, []
    # A stop after this start: it was restarted. (The shutdown before the boot logs its own stop
    # seconds before the boot, close enough to count as "since the boot" with the slack.)
    if any((t := _zoned(e.time)) is None or t >= at for _, e in context.of("fail2ban.stop")):
        return [], None, []
    why = (
        f"{', '.join(sorted(tables))}: fail2ban makes it at its first ban; the host booted"
        f" {boot.isoformat()}, fail2ban-server started {started.isoformat()}, and its log shows"
        " no ban since the boot, nor does its database"
    )
    return explained, why, [{"event": index}]


@check(
    "net.config",
    "Changes to hosts, resolver, TCP wrappers and the firewall",
    needs_baseline=True,
    variants=(
        "file",
        "firewall",
        "empty_chain",
        "json_lost",
        "f2b_after_reboot",
        VARIANT,
        NEW_VARIANT,
    ),
)
def config(context: Context) -> list[Finding]:
    findings = []
    explained: list[tuple[str, str, str, str, dict]] = []
    newly: list[tuple[str, str, str, str, dict]] = []
    files = context.changes("network_files")
    for how in ("added", "removed", "changed"):
        for path in files[how]:
            if how == "changed" and _same_resolver(context, path, files[how][path]):
                continue  # resolv.conf rewritten, its settings as they were (DD.4)
            result = config_result(context, "network_files", path) if how != "removed" else None
            if explains(result, how) or (  # the distribution's own file, an update (#250)
                how == "changed" and mode_put_back(result, files[how][path])
            ):
                explained.append(("network_files", path, how, path, result))
                continue
            if how == "added" and from_new_package(result):
                newly.append(("network_files", path, how, path, result))
                continue
            if how == "changed" and _only_dates(context, path, files[how][path]):
                continue
            findings.append(
                Finding(
                    "net.config",
                    f"A network configuration file was {how}",
                    COMPROMISE,
                    "medium",
                    path + unverified_note(result),
                    [f"path:{path}"],
                    [context.change_ref("network_files", path, how)],
                    new=context.new_since_previous("network_files", path),
                    uncertain=context.uncertain("network_files"),
                    variant="file",
                )
            )
    what = "Network configuration files"
    if explained:
        findings.append(updated(context, "net.config", what, explained))
    if newly:
        findings.append(updated(context, "net.config", what, newly, new=True))
    rules = context.changes("firewall_rules")
    if rules.get("nft_json") == NFT_JSON_STARTED:
        context.gaps.append(
            "nftables rules read as JSON aren't compared with this baseline, from before they"
            " were read so (the text listing still is): a new baseline compares both"
        )
    elif rules.get("nft_json") == NFT_JSON_LOST:
        # Growing the ruleset past what's read would take it away: said, not assumed.
        why = context.snapshot.live.get("nft_json_unread")
        findings.append(
            Finding(
                "net.config",
                "nftables rules can no longer be read as JSON",
                COMPROMISE,
                "medium",
                "the baseline has them, this collection doesn't: a rule's comment could now"
                " disguise what follows it in the text listing" + (f" ({why})" if why else ""),
                [],
                [],
                new=not read_without_json(context.previous_snapshot),
                uncertain=context.uncertain("firewall_rules"),
                variant="json_lost",
            )
        )
    everywhere = set(context.items("firewall_rules")) | set(
        context.baseline_snapshot.sections["firewall_rules"].items
        if context.baseline_snapshot and "firewall_rules" in context.baseline_snapshot.sections
        else ()
    )
    index = _FirewallIndex(everywhere)
    for how in ("added", "removed"):
        # The text first: it has what JSON leaves out (iptables-nft's arguments).
        lines = sorted(rules[how], key=lambda k: (k.startswith(f"{NFT_JSON}: "), k))
        if how == "removed":
            gone, why, shown_by = _f2b_after_reboot(context, lines)
            if gone:
                findings.append(
                    Finding(
                        "net.config",
                        "fail2ban's firewall table missing after a reboot, before its first ban",
                        COMPROMISE,
                        "info",
                        why or "",
                        [],
                        [context.change_ref("firewall_rules", k, how) for k in gone[:50]]
                        + shown_by[:5],
                        new=any(context.new_since_previous("firewall_rules", k) for k in gone),
                        uncertain=context.uncertain("firewall_rules"),
                        variant="f2b_after_reboot",
                        entities_complete=False,
                    )
                )
                explained_lines = set(gone)
                lines = [k for k in lines if k not in explained_lines]
        empty = [k for k in lines if index.no_effect(k)]
        kept_empty = set(empty)
        lines = [k for k in lines if k not in kept_empty]
        if empty:
            findings.append(_empty_chains(context, how, empty))
        if not lines:
            continue
        as_json = sum(k.startswith(f"{NFT_JSON}: ") for k in lines)
        # One finding per direction: a reloaded ruleset changes many lines.
        # (Chains Docker, Kubernetes and fail2ban manage are summarised in
        # the snapshot, so their churn doesn't reach here.)
        shown = "; ".join(lines[:3]) + (f" and {len(lines) - 3} more" if len(lines) > 3 else "")
        findings.append(
            Finding(
                "net.config",
                f"Firewall rules {how} since the baseline",
                COMPROMISE,
                "medium",
                f"{len(lines) - as_json or as_json} rule line(s) {how}"
                f"{f' ({as_json} read as JSON)' if as_json else ''}: {shown}"[:400],
                [],
                [context.change_ref("firewall_rules", key, how) for key in lines[:50]],
                new=any(context.new_since_previous("firewall_rules", k) for k in lines),
                uncertain=context.uncertain("firewall_rules"),
                variant="firewall",
                entities_complete=False,
            )
        )
    return findings


# Who rewrites a "managed" chain (checker/snapshot.py collapses their rules):
# a chain named so while its owner isn't running is a disguise.
CHAIN_OWNERS = (
    ("docker", ("dockerd",)),
    ("kube-", ("kube-proxy", "kubelet", "k3s", "k3s-server", "k3s-agent")),
    ("cali-", ("calico-node",)),
    ("cilium", ("cilium-agent",)),
    ("f2b-", ("fail2ban-server",)),
    ("flannel", ("flanneld",)),
    ("cni-", ("kubelet", "containerd", "crio", "podman", "k3s")),
    ("libvirt_", ("libvirtd", "virtqemud", "virtnetworkd")),
    ("ts-", ("tailscaled",)),
)
# A whole key: a managed chain, or fail2ban's set in its table. Anchored, so a
# rule's comment can't read as one.
_MANAGED_KEY = re.compile(
    r"^(?:\S+: )?\[(?:(?:[^\]]* / )?chain (\S+)|\S+ (\S+) / set \S+)\]"
    r" \(managed by other software: rules not compared\)$"
)


@check("net.firewall_comment", "Firewall rules a comment may be disguising")
def firewall_comment(context: Context) -> list[Finding]:
    """A string with a line break or a quote, or a listing with a chain nft's
    JSON doesn't have: nothing ordinary rules give, and how a comment passes for
    structure in `nft list ruleset`. That text is then compared literally."""
    odd = context.snapshot.live.get("nft_odd_comments")
    if not odd:
        return []
    return [
        Finding(
            "net.firewall_comment",
            "A firewall comment may be disguising rules",
            COMPROMISE,
            "medium",
            f"`nft list ruleset` shows {odd} sign(s) of a comment passing for rules (a line"
            " break or quote in a string, or a chain, set or table nft's JSON doesn't list):"
            " read the rules with `nft -j list ruleset` and `iptables-nft-save` instead. The"
            " text is compared literally while this lasts, so more may show as changed",
            [],
            [],
            new=not (
                context.previous_snapshot and context.previous_snapshot.live.get("nft_odd_comments")
            ),
        )
    ]


@check(
    "net.managed_chain",
    "Firewall chains or sets named like another program's, which isn't running",
)
def managed_chains(context: Context) -> list[Finding]:
    """Their rules aren't compared (they change all the time), so the name
    must be earned: the program that writes such chains must be running."""
    running = {_runs(p)[1] for p in _processes(context).values()}
    rules = context.items("firewall_rules")
    if any(k.startswith("nft: ") for k in rules) and not any(
        k.startswith(f"{NFT_JSON}: ") for k in rules
    ):
        context.gaps.append(
            "nftables rules were read only as text (an nft without JSON, a very large ruleset,"
            " or an older collection): a rule's comment could disguise what follows it"
        )
    findings = []
    said = set()
    for key in context.items("firewall_rules"):
        match = _MANAGED_KEY.search(key)
        if not match:
            continue
        chain = match.group(1) or match.group(2)
        if chain in said:  # a table's several sets: once
            continue
        said.add(chain)
        owners = next(
            (names for prefix, names in CHAIN_OWNERS if chain.lower().startswith(prefix)), ()
        )
        if not owners or running & set(owners):
            continue
        findings.append(
            Finding(
                "net.managed_chain",
                "A firewall chain or table named like another program's, which isn't running",
                COMPROMISE,
                "medium",
                f"{chain}: named like {owners[0]}'s, whose contents aren't compared, but"
                f" {' or '.join(owners)} isn't running",
                [],
                [{"item": ["firewall_rules", key]}],
            )
        )
    return findings


# Rules in fail2ban's chains that fail2ban doesn't write (plans/f2b-chain-rules-plan-2026-11-30.md,
# John, 2026-11-30): reported whenever they're there, baseline or not (decision 2), since its
# chains were summarised and no one reviewing a baseline saw them. The snapshot finds them in nft's
# JSON and iptables-legacy-save's text; read from nft's text alone, or from a listing cut short,
# the chains aren't checked (decision 4), and an extension nft doesn't name can't be judged
# (decision 6): the coverage says so.
_F2B_CHAIN_KEY = re.compile(
    r"^(nft|nft-json|iptables-legacy-save|ip6tables-legacy-save): \[([^\]]* / chain f2b-[^\]]*)\]",
    re.IGNORECASE,
)
_F2B_FIELDS = ("program", "where", "why", "rule")


def _f2b_rules(snapshot: Snapshot | None) -> list[dict[str, str]]:
    """What the snapshot found in fail2ban's chains; an entry not as the snapshot writes it is
    reported as unread, never dropped."""
    rules = snapshot.live.get("f2b_chain_rules") if snapshot else None
    if rules is None:
        return []
    if not isinstance(rules, list):
        rules = [rules]
    return [
        {k: r[k] for k in _F2B_FIELDS}
        if isinstance(r, dict) and all(isinstance(r.get(k), str) for k in _F2B_FIELDS)
        else {"program": "?", "where": "?", "why": "not read", "rule": str(r)[:300]}
        for r in rules
    ]


def _f2b_unchecked(context: Context) -> list[str]:
    """Why fail2ban's chains, where the rules show them, weren't checked."""
    live = context.snapshot.live
    sources = live.get("f2b_chain_sources")
    sources = {s for s in sources if isinstance(s, str)} if isinstance(sources, list) else set()
    if live.get("nft_json_unread"):
        sources.discard(NFT_JSON)
    chains: dict[str, set[str]] = {}
    for key in context.items("firewall_rules"):
        if match := _F2B_CHAIN_KEY.match(key):
            chains.setdefault(match.group(1), set()).add(match.group(2))
    why = []
    # Every chain the text shows must be in the JSON read: a JSON that lost one checked nothing.
    if chains.get("nft") and (
        NFT_JSON not in sources or chains["nft"] - chains.get(NFT_JSON, set())
    ):
        why.append("nft's rules read only as text, or its JSON without them")
    for program in ("iptables-legacy-save", "ip6tables-legacy-save"):
        if chains.get(program) and program not in sources:
            why.append(f"{program}'s output cut short")
    return why


@check("net.f2b_chain_rule", "Rules in fail2ban's chains that fail2ban doesn't write")
def f2b_chain_rules(context: Context) -> list[Finding]:
    """fail2ban's own rules only test, then reject, drop, return or log, or go to another of its
    chains, and a return that tests nothing comes last: anything else there (an accept, a jump
    elsewhere, a mark, NAT) wasn't written by fail2ban, and an accept in a chain INPUT jumps to
    ends INPUT for that traffic."""
    unchecked = _f2b_unchecked(context)
    if unchecked:
        context.gaps.append(
            "fail2ban's chains weren't checked for rules fail2ban doesn't write: "
            + "; ".join(unchecked)
        )
    found = _f2b_rules(context.snapshot)
    unnamed = [r for r in found if r["why"] == F2B_UNNAMED]
    if unnamed:
        context.gaps.append(
            f"{len(unnamed)} rule(s) in fail2ban's chains use {F2B_UNNAMED} (older nft, such as"
            " Ubuntu 22.04's 1.0.2, names none) and its text didn't line up with its JSON, so"
            " whether fail2ban wrote them can't be told"
        )
    rules = [r for r in found if r["why"] != F2B_UNNAMED]
    if not rules:
        return []
    before = {(r["where"], r["rule"]) for r in _f2b_rules(context.previous_snapshot)}
    shown = "; ".join(f"{r['where']}: {r['why']} ({r['rule']})" for r in rules[:3])
    more = f" and {len(rules) - 3} more" if len(rules) > 3 else ""
    items = context.items("firewall_rules")
    summary = " (managed by other software: rules not compared)"
    refs = []
    for r in rules:
        key = f"{r['program']}: [{r['where']}]{summary}"
        if key in items and {"item": ["firewall_rules", key]} not in refs:
            refs.append({"item": ["firewall_rules", key]})
    return [
        Finding(
            "net.f2b_chain_rule",
            "A firewall rule in fail2ban's chain that fail2ban doesn't write",
            COMPROMISE,
            "medium",
            f"{len(rules)} rule(s) fail2ban doesn't write, in its chains: {shown}{more}"[:400],
            [],
            refs[:50],
            new=context.previous_snapshot is None
            or any((r["where"], r["rule"]) not in before for r in rules),
        )
    ]


@check("net.promiscuous", "Interfaces in promiscuous mode (capturing all traffic)")
def promiscuous(context: Context) -> list[Finding]:
    processes = _processes(context)
    capturing = {
        _runs(p)[1]
        for sock in context.snapshot.live.get("sockets", [])
        if str(sock.get("protocol")) == "packet"
        for p in _holders(sock, processes)
    }
    known = capturing & CAPTURE_TOOLS
    findings = []
    for name, item in context.items("interfaces").items():
        if not item.get("promiscuous"):
            continue
        if item.get("bridge_port") or item.get("bridge") or item.get("master"):
            continue  # bridges, their ports, bonds, Open vSwitch: by design
        findings.append(
            Finding(
                "net.promiscuous",
                "An interface in promiscuous mode",
                COMPROMISE,
                "low" if known else "medium",
                f"{name}"
                + (
                    f" (a capture tool is running: {', '.join(sorted(known))})"
                    if known
                    else "; programs holding packet sockets: "
                    + (", ".join(sorted(capturing)) or "none")
                ),
                [],
                [{"item": ["interfaces", name]}],
            )
        )
    return findings


@check(
    "net.transfer",
    "Weak signs of data leaving: large archives in scratch places, transfer tools talking out",
    variants=("archive", "tool", "counters"),
)
def transfer(context: Context) -> list[Finding]:
    """Each weak alone (low): mostly material for chains. An archive names
    its owner and when it was written, so the data-leaving chain can tie it
    to a transfer tool that account ran (plans/first-check-scoring-plan,
    decision 4)."""
    findings = []
    processes, users = _processes(context), _accounts_by_uid(context)
    for path, item in context.items("unusual_files").items():
        if (item.get("size") or 0) >= LARGE_ARCHIVE and ARCHIVE.search(path.lower()):
            uid = item.get("uid")
            owner = [f"account:{users.get(uid, str(uid))}"] if uid is not None else []
            written = item.get(ARCHIVE_TIME) or item.get("mtime")
            findings.append(
                Finding(
                    "net.transfer",
                    "A large archive in a scratch place",
                    COMPROMISE,
                    "low",
                    f"{path} ({item.get('size') // (1024 * 1024)} MB)",
                    [f"path:{path}", *owner],
                    [{"item": ["unusual_files", path]}],
                    written,
                    written,
                    variant="archive",
                )
            )
    for sock in context.snapshot.live.get("sockets", []):
        remote = sock.get("remote") or []
        if not _open(sock) or not _public(str(remote[0])):
            continue
        for process in _holders(sock, processes):
            tool = _transfer_tool(process, processes)
            if tool is None:
                continue
            found = _socket_finding(
                "net.transfer",
                "A transfer tool talking to a public address",
                "low",
                tool,
                sock,
                users,
                "tool",
            )
            # Still talking when the collection ran: seen from its start until then.
            found.last_seen = context.collected_at or found.last_seen
            findings.append(found)
    for interface in context.snapshot.live.get("interfaces", []):
        name = str(interface.get("name"))
        rx, tx = interface.get("rx_bytes") or 0, interface.get("tx_bytes") or 0
        if VIRTUAL_BRIDGES.match(name):
            continue
        if tx > 10 * max(rx, 1) and tx > 1024**3:
            findings.append(
                Finding(
                    "net.transfer",
                    "An interface has sent far more than it received",
                    COMPROMISE,
                    "low",
                    f"{name}: sent {tx // 1024**2} MB, received {rx // 1024**2} MB since boot"
                    " (normal for a server that serves files)",
                    [],
                    [{"item": ["interfaces", name]}],
                    variant="counters",
                )
            )
    return findings


# --- The outside port scan (plans/outside-port-scan-plan-2026-12-11.md) ---------------------

# A socket bound to every address (read, never bound to here).
_ANY_IPV4 = ipaddress.ip_address("0.0.0.0")  # noqa: S104
_ANY_IPV6 = ipaddress.ip_address("::")
# checker.outside.FORMAT: the record this check reads. 1, from before the control try, can't
# tell a transparent proxy's answers from the server's.
_SCAN_FORMAT = 2


def _explains(listening_at: Any, address: Any) -> bool:
    """A socket listening at `listening_at` takes connections to `address`: the same address;
    0.0.0.0, every IPv4 one; ::, every address (often dual-stack: taken so, whatever
    IPV6_V6ONLY says, so as never to call a port hidden that a listener takes)."""
    if listening_at == address or listening_at == _ANY_IPV6:
        return True
    return listening_at == _ANY_IPV4 and getattr(address, "version", None) == 4


def _list(value: Any) -> list[Any]:
    """A list from the scan's record, or none: an odd value never makes the check raise."""
    return value if isinstance(value, list) else []


def _ranges_text(ranges: list[Any]) -> str:
    """[[1, 1023], [8080, 8080]] as "1-1023, 8080", the first few."""
    ranges = _list(ranges)
    parts = []
    for item in ranges[:6]:
        if isinstance(item, list) and len(item) == 2:
            low, high = item
            parts.append(str(low) if low == high else f"{low}-{high}")
    return ", ".join(parts) + (", …" if len(ranges) > 6 else "")


def _covered(port: int, ranges: list[Any]) -> bool:
    return any(
        isinstance(r, (list, tuple))
        and len(r) == 2
        and type(r[0]) is int
        and type(r[1]) is int
        and r[0] <= port <= r[1]
        for r in _list(ranges)
    )


def _listening(context: Context) -> list[tuple[Any, int]]:
    """Each TCP listening socket in the server's own tables: (its address, its port), in any
    network namespace (a container's listener, reached through a forwarding rule, counts)."""
    found = []
    for sock in context.snapshot.live.get("sockets", []):
        if not str(sock.get("protocol") or "").startswith("tcp"):
            continue
        if str(sock.get("state") or "").lower() != "listen":
            continue
        local = sock.get("local")
        if isinstance(local, list) and len(local) == 2 and type(local[1]) is int:
            found.append((_address(str(local[0])), local[1]))
    return found


def _own_addresses(context: Context) -> tuple[set[Any], bool]:
    """The server's own addresses, as the collector read them in this run, and whether the
    list is whole."""
    recorded = context.snapshot.live.get("addresses")
    if not isinstance(recorded, dict):
        return set(), False
    own = {_address(str(a)) for a in recorded.get("ipv4") or []}
    own |= {
        _address(str(entry.get("address")))
        for entry in recorded.get("ipv6") or []
        if isinstance(entry, dict)
    }
    own.discard(None)
    return own, recorded.get("truncated") is False


def _why_not_scanned(entry: dict[str, Any]) -> str:
    if entry.get("over_limit"):
        return "past the limit of addresses a server"
    if entry.get("timed_out"):
        return "the scan's time ran out first"
    key = entry.get("host_key")
    if key == "different":
        at = f" at port {entry['ssh_at']}" if type(entry.get("ssh_at")) is int else ""
        return f"it answered{at} with another server's SSH host key"
    if key == "unreachable":
        tried = [p for p in _list(entry.get("ssh_tried")) if type(p) is int]
        at = (" at port " + " or ".join(map(str, tried))) if tried else ""
        return (
            f"the tool couldn't reach SSH{at} (no route from the tool's machine, such as IPv6"
            " where it has none, nothing listening, or no answer in time)"
        )
    if key == "unknown":
        return "it didn't show this server's trusted SSH host key"
    return f"its SSH port didn't answer ({entry.get('ssh_port') or 'not tried'})"


def _not_answering_for_itself(context: Context) -> tuple[list[Any], list[int], list[str]]:
    """What makes a port answer with no listener of the server's own: the ports its firewall
    forwards or answers itself, and those IPVS serves. Each reason it can't be told, for the
    coverage; then no port is compared (a false critical finding is worse than none)."""
    live = context.snapshot.live
    problems = []
    loaded = live.get("firewall_loaded") if isinstance(live.get("firewall_loaded"), dict) else {}
    forwarding = live.get("forwarding") if isinstance(live.get("forwarding"), dict) else None
    wanted = [
        listing
        for listing, flag in (
            ("nft", "nf_tables"),
            ("iptables-legacy-save", "ip_tables"),
            ("ip6tables-legacy-save", "ip6_tables"),
        )
        if loaded.get(flag)
    ]
    read = set((forwarding or {}).get("listings") or [])
    flags = ("nf_tables", "ip_tables", "ip6_tables")
    if not all(isinstance(loaded.get(flag), bool) for flag in flags):
        problems.append("whether a firewall is loaded wasn't read")
    failed = set(_list((forwarding or {}).get("failed")))
    missing = [listing for listing in wanted if listing not in read or listing in failed]
    if missing:
        problems.append(f"the firewall's rules weren't read whole ({', '.join(missing)})")
    if forwarding and forwarding.get("cut"):
        problems.append("the firewall's rules were cut short")
    if forwarding and forwarding.get("all_ports"):
        problems.append("a firewall rule forwards or answers every port, or ports it can't name")
    ip_vs = live.get("ip_vs") if isinstance(live.get("ip_vs"), dict) else None
    if ip_vs and (ip_vs.get("unknown") or ip_vs.get("truncated") or ip_vs.get("all_ports")):
        problems.append("the kernel load balancer's (IPVS) services weren't read whole")
    forwarded = list((forwarding or {}).get("ports") or [])
    served = [p for p in (ip_vs or {}).get("ports") or [] if type(p) is int]
    return forwarded, served, problems


@check("net.hidden_listener", "Ports that answer from outside with no listener on the server")
def hidden_listener(context: Context) -> list[Finding]:
    """A port that answered the controller before and after the collection, at one of the
    server's own addresses, with no listening socket for it in the server's tables and nothing
    else that answers for it: the server hides it, as a rootkit hides a process."""
    scan = context.outside
    if not isinstance(scan, dict):
        context.gaps.append(
            "no outside port scan with this collection (turned off for this server, or from"
            " before the scan), so listeners hidden from the server's tables weren't looked for"
        )
        return []
    if scan.get("problem"):
        context.gaps.append(f"the outside port scan: {str(scan['problem'])[:120]}")
        return []
    if scan.get("format") != _SCAN_FORMAT:
        context.gaps.append("the outside port scan: a record this version doesn't read")
        return []
    if _list(scan.get("intercepted")):
        context.gaps.append(
            "the outside port scan wasn't compared: something on the tool's own network answered"
            " at an address set aside that nothing can answer at (a transparent proxy?), so an"
            " open port says nothing about the server"
        )
        return []
    if scan.get("login_resolved") is False:
        context.gaps.append("the outside port scan: the login address didn't resolve")
    listeners = context.snapshot.sections.get("listeners")
    if listeners is None or not listeners.complete:
        context.gaps.append(
            "the outside port scan wasn't compared: the server's listening sockets weren't all read"
        )
        return []
    forwarded, served, problems = _not_answering_for_itself(context)
    if problems:
        context.gaps.append("the outside port scan wasn't compared: " + "; ".join(problems))
        return []
    own, whole = _own_addresses(context)
    listening = _listening(context)
    ssh_port = scan.get("ssh_port")
    findings = []
    for entry in _list(scan.get("addresses")):
        if not isinstance(entry, dict):
            continue
        address = str(entry.get("address") or "")
        parsed = _address(address)
        if not entry.get("scanned"):
            context.gaps.append(
                f"the outside port scan didn't scan {address}: {_why_not_scanned(entry)}"
            )
            continue
        if parsed not in own:
            why = (
                "it isn't one of the server's own addresses (NAT, a load balancer or a proxy in"
                " front)"
                if whole
                else "the server's own addresses weren't all read"
            )
            context.gaps.append(f"the outside port scan of {address} wasn't compared: {why}")
            continue
        if _list(entry.get("untried")):
            context.gaps.append(
                f"the outside port scan of {address} didn't try ports"
                f" {_ranges_text(entry['untried'])}"
                + (": the scan's time ran out" if entry.get("timed_out") else "")
                + (": the network said nothing arrives" if entry.get("unreachable") else "")
            )
        at = entry.get("ssh_at", ssh_port)  # where the first try reached it
        opened = [p for p in _list(entry.get("open")) if type(p) is int and p != at]
        again = {p for p in _list(entry.get("again")) if type(p) is int}
        # The second try may not have reached a port (its time ran out, the network gave up, or
        # it never ran): such a port can't be confirmed, and is named, never taken as gone.
        whole_again = (
            isinstance(entry.get("again"), list)
            and not entry.get("again_timed_out")
            and not entry.get("again_unreachable")
        )
        retry_untried = _list(entry.get("again_untried"))
        unconfirmed = []
        for port in opened:
            if port not in again:
                if not whole_again or _covered(port, retry_untried):
                    unconfirmed.append(port)
                continue  # otherwise it came or went between the two tries
            if any(p == port and _explains(a, parsed) for a, p in listening):
                continue
            if _covered(port, forwarded) or port in served:
                continue
            findings.append(
                Finding(
                    "net.hidden_listener",
                    "A port that answers from outside with no listener on the server",
                    COMPROMISE,
                    "critical",
                    f"{address} port {port}: it answered the tool's connection before and after"
                    " the collection, and no listening socket in the server's own tables"
                    " matches it, nor a firewall forwarding rule or the kernel's load balancer"
                    " (IPVS). The server may be hiding it, as a rootkit hides a process. An eBPF"
                    " load balancer (Cilium's, for one) answers with neither: if this server"
                    " runs one, check that first",
                    [f"address:{address}", f"port:{port}"],
                    [{"outside": [address, port]}],
                    entry.get("started_at"),
                    entry.get("again_at") or entry.get("ended_at"),
                    uncertain=None,
                )
            )
        if unconfirmed:
            shown = ", ".join(str(p) for p in unconfirmed[:10])
            more = ", …" if len(unconfirmed) > 10 else ""
            context.gaps.append(
                f"the outside port scan of {address}: ports {shown}{more} answered but weren't"
                " tried again after the collection, so they weren't compared"
            )
    return findings
