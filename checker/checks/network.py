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
from typing import Any

from checker.checks import COMPROMISE, Context, Finding, check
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
from checker.snapshot import NFT_JSON, NFT_JSON_LOST, NFT_JSON_STARTED, read_without_json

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
WEB_USERS = {"www-data", "apache", "nginx", "httpd", "lighttpd", "wwwrun"}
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


@check(
    "net.config",
    "Changes to hosts, resolver, TCP wrappers and the firewall",
    needs_baseline=True,
    variants=("file", "firewall", "empty_chain", "json_lost", VARIANT, NEW_VARIANT),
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
    """Each weak alone (low): mostly material for chains."""
    findings = []
    for path, item in context.items("unusual_files").items():
        if (item.get("size") or 0) >= LARGE_ARCHIVE and ARCHIVE.search(path.lower()):
            findings.append(
                Finding(
                    "net.transfer",
                    "A large archive in a scratch place",
                    COMPROMISE,
                    "low",
                    f"{path} ({item.get('size') // (1024 * 1024)} MB)",
                    [f"path:{path}"],
                    [{"item": ["unusual_files", path]}],
                    variant="archive",
                )
            )
    processes, users = _processes(context), _accounts_by_uid(context)
    for sock in context.snapshot.live.get("sockets", []):
        remote = sock.get("remote") or []
        if not _open(sock) or not _public(str(remote[0])):
            continue
        for process in _holders(sock, processes):
            if _runs(process)[1] not in DOWNLOADERS:
                continue
            findings.append(
                _socket_finding(
                    "net.transfer",
                    "A transfer tool talking to a public address",
                    "low",
                    process,
                    sock,
                    users,
                    "tool",
                )
            )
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
