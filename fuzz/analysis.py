"""Fuzz harness: a collection's records into events and the snapshot, and the
checks and the score over them.

On a server that has been broken into, root writes every record and line this
reads. It runs what `checker.analysis.parse_bundle` and `checker.assess`
run, without the store or the encryption: the stream walked (gzip, JSON
Lines, the protocol's order, each source's chunks into lines) into the event
builder and the snapshot builder together, the events merged, the tool's own
session marked and the events sorted, the snapshot finished; then every check
over them with a threat pack in force, compared with an honest collection,
the score, the coverage and the official checks' targets; then the same again
with the crafted collection as the one before the honest one (each collection
is that for the next). tests/test_fuzz_corpus.py checks the corpus reads here as
`parse_bundle` reads it.

A walk stops at a `ProtocolError` and keeps what it read; nothing else may
escape. A check that fails is a failure too: `run_checks` records it and
goes on, so a crafted record that breaks a check hides what it would have
found.

Property: the stream walked in random pieces gives the same events and the
same snapshot as the stream walked whole.

See docs/fuzzing.md and plans/fuzzing-scorecard-plan-2026-12-05.md.
"""

import base64
import importlib.util
import json
import random
import zlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from checker.assess import coverage, evaluate, exposure_records, official_notes
from checker.bundle import Tee, _Walk
from checker.checks import Context
from checker.events import EventBuilder, mark_own_session, merge_duplicates
from checker.official import authselect_targets, config_targets
from checker.official import targets as official_targets
from checker.packs.format import read as read_pack
from checker.snapshot import FULL, Snapshot, SnapshotBuilder, compare


def _sibling(name: str):
    spec = importlib.util.spec_from_file_location(
        f"fuzz_{name}", Path(__file__).with_name(f"{name}.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The stream harness's mutator: unpacks a stream, changes its records,
# repairs the counts and packs it again.
_stream = _sibling("stream")
_pack, _repair = _stream._pack, _stream._repair
MAX_LEN = _stream.MAX_LEN

HOST_START = datetime(2027, 1, 2, 12, 0, 30, tzinfo=UTC)  # the host's clock
CONTROLLER_START = HOST_START - timedelta(seconds=30)


# The tool's own run as the controller stores it (made up): the seeds' login
# of `scanner` and its sudo fall inside it. The controller writes this, not the
# server, but what it is matched against is the server's.
SESSION = {
    "user": "scanner",
    "started_at": CONTROLLER_START.isoformat(),
    "ended_at": (CONTROLLER_START + timedelta(minutes=10)).isoformat(),
    "local_port": 41000,
    "client_key_fingerprint": "SHA256:scannerkey",
}

# A made-up threat pack in force, for the seed host's PHP and a made-up web
# application: its exposure is judged from the packages and their changes and
# from the application's version folders in the web root, its mitigation from
# php.ini.
PACK = read_pack(b"""\
format: 1
id: fuzz-2026-12
version: 1
title: "Fuzz: a made-up threat for the harness"
published: 2026-12-21
cves: [CVE-2026-100001]
exposure:
  window_start: 2026-12-20T00:00:00Z
  first_seen_in_wild: 2026-12-21T00:00:00Z
  likelihood_ratio: 5
  packages:
    - release: "ubuntu:24.04"
      binary_names: [php8.3-fpm]
      fixed: "8.3.6-0ubuntu0.24.04.6"
      source: https://example.com/notice
  stale_code: {programs: ["php-fpm*"]}
  applications:
    - name: ExampleApp
      folder: "exampleapp_v*"
      versions: "2.3.*"
      fixed: "2.3.4"
      source: https://example.com/notice
mitigations:
  - id: upload-progress-off
    setting: {kind: php_ini, name: session.upload_progress.enabled}
    expect: "off"
    default: "on"
    covers: [CVE-2026-100001]
    text: Turn off upload progress tracking.
detections:
  - id: worker-child
    check: web.worker_child
    likelihood_ratio: 20
remediation:
  - Upgrade PHP.
references:
  - https://example.com/advisory
""")

try:  # what the analysis's guards catch is a failure here
    from checker import record_shapes

    record_shapes.STRICT = True
    _GUARDED = True
except ImportError:  # before GHSA-96cr-658g-hm2c
    _GUARDED = False


def walk(pieces: list[bytes]) -> tuple[EventBuilder, Snapshot, str | None]:
    """As parse_bundle: the builders fed by one walk, and why it stopped."""
    builder = EventBuilder(controller_started=CONTROLLER_START)
    state = SnapshotBuilder()
    walker = _Walk(Tee(builder, state))
    for piece in pieces:
        walker.write(piece)
    walker.finish()
    return builder, state.finish(), walker.problem


def parsed(pieces: list[bytes]) -> tuple[list, Snapshot, str | None]:
    builder, snapshot, problem = walk(pieces)
    if not _GUARDED:
        # Before the guards, a builder noted a source it couldn't read and went
        # on; with them, STRICT makes it raise. (Gaps hold the server's text, so
        # they are read only here.)
        unread = [g for s in snapshot.sections.values() for g in s.gaps if "couldn't be read" in g]
        if unread:
            raise AssertionError(unread[0])
    events = merge_duplicates(builder.events)
    mark_own_session(events, SESSION, builder.sudo_lookup)
    events.sort(key=lambda e: (e.corrected or "", e.source))
    if builder.web.lines:
        snapshot.live["web_requests"] = builder.web.summary()
    return events, snapshot, problem


def _pieces(data: bytes) -> list[bytes]:
    rng = random.Random(zlib.crc32(data))  # noqa: S311 (not for security)
    pieces, at = [], 0
    while at < len(data):
        size = rng.choice((1, 7, 64, 1000, 65536))
        pieces.append(data[at : at + size])
        at += size
    return pieces


_BASELINE: list[tuple[list, Snapshot]] = []


def _baseline() -> tuple[list, Snapshot]:
    """The host-state seed's events and snapshot: the honest collection the
    crafted one is compared with, as baseline and as the one before or after."""
    if not _BASELINE:
        events, snapshot, _ = parsed([seeds()["seed-host-state"]])
        _BASELINE.append((events, snapshot))
    return _BASELINE[0]


def _evaluate(
    events: list, snapshot: Snapshot, before: list, earlier: Snapshot, packs: list | None = None
) -> tuple:
    """Every check over a collection, as assess.analyze runs them: `earlier`
    is both the baseline and the collection before this one. `packs`: the
    threat packs in force (the made-up PACK unless given; fuzz/packs.py gives
    its own)."""
    differences = compare(earlier, snapshot)
    at = (CONTROLLER_START - timedelta(days=1)).isoformat()
    context = Context(
        host="fuzz-host",
        bundle_id="fuzz-bundle",
        events=events,
        snapshot=snapshot,
        baseline_id="fuzz-baseline",
        since_baseline=differences,
        since_previous=differences,
        earlier_events=lambda: [before],
        baseline_events=lambda: before,
        scanner=SESSION["user"],
        previous_time=at,
        previous_snapshot=earlier,
        baseline_time=at,
        baseline_snapshot=earlier,
        packs=[PACK] if packs is None else packs,
        collected_at=CONTROLLER_START.isoformat(),
    )
    found, ran, _, _ = evaluate(context, (0.05, "configuration"))
    exposure_records(context.exposures)  # what analyze stores of them
    failed = [r["status"] for r in ran if r["status"].startswith("failed")]
    # The one failure evaluate notes as a gap rather than a check's status.
    failed += [g for g in context.gaps if g.startswith("threat packs' references to checks failed")]
    if failed:
        raise AssertionError(failed[0])
    # What analyze works out beside the checks: the official checks' targets
    # (the files to compare with the packages' own) and the coverage.
    official_notes(None, len(official_targets(snapshot, differences)))
    official_targets(snapshot, differences, every=True)
    config_targets(snapshot, differences, earlier)
    authselect_targets(snapshot, differences)
    coverage({"summary": None, "status": "complete"}, None, events, {}, snapshot)
    return found, ran


def assess(events: list, snapshot: Snapshot) -> tuple[list, list]:
    """Every check over the crafted collection, compared with the honest one;
    then over the honest one, with the crafted one as the collection before it
    and its baseline: the crafted collection's findings and what each check
    did."""
    honest_events, honest = _baseline()
    found, ran = _evaluate(events, snapshot, honest_events, honest)
    _evaluate(honest_events, honest, events, snapshot)
    return found, ran


def one_input(data: bytes) -> None:
    events, snapshot, problem = parsed([data])
    again, snapshot_again, problem_again = parsed(_pieces(data))
    # zlib drops what the call that finds a damaged gzip stream would have
    # given, so how much of such a stream is read depends on the pieces; it
    # is broken either way.
    if any(p and p.startswith("not a valid gzip stream") for p in (problem, problem_again)):
        assess(events, snapshot)
        return
    if [e.as_dict() for e in events] != [e.as_dict() for e in again]:
        raise AssertionError("events differ between the stream walked whole and in pieces")
    if snapshot.as_dict() != snapshot_again.as_dict():
        raise AssertionError("snapshots differ between the stream walked whole and in pieces")
    assess(events, snapshot)


def mutate(data: bytes, max_size: int, seed: int, mutate_bytes) -> bytes:
    """The stream harness's mutator, with lines from the seeds' logs and
    configuration mixed into the sources' text now and then."""
    rng = random.Random(seed)  # noqa: S311 (not for security)
    if rng.random() < 0.2:
        changed = _change_text(data, rng, mutate_bytes)
        if changed is not None and len(changed) <= max_size:
            return changed
    # A seed of its own: the stream mutator's first draw would be the one that
    # just chose not to change text.
    return _stream.mutate(data, max_size, rng.getrandbits(32), mutate_bytes)


def _change_text(data: bytes, rng: random.Random, mutate_bytes) -> bytes | None:
    """One source chunk's text changed: a line's bytes mutated, or a line from
    another source put in, so the line parsers get text near what they know."""
    lines = _stream._unpack(data)
    if not lines:
        return None
    chunks = []
    for at, line in enumerate(lines):
        try:
            value = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(value, dict) and value.get("type") == "chunk":
            chunks.append((at, value))
    if not chunks:
        return None
    at, chunk = rng.choice(chunks)
    try:
        text = base64.b64decode(chunk.get("data") or "", validate=False)
    except (ValueError, TypeError):
        return None
    parts = text.split(b"\n")
    where = rng.randrange(len(parts))
    if rng.random() < 0.5:
        parts[where] = mutate_bytes(parts[where], len(parts[where]) + 64)
    else:
        parts.insert(where, rng.choice(_TEXT_LINES).encode())
    chunk["data"] = base64.b64encode(b"\n".join(parts)).decode()
    lines[at] = json.dumps(chunk).encode()
    return _pack(_repair(lines))


# --- Seeds ------------------------------------------------------------------------
#
# Made up, never from a real server; documentation addresses only. The record
# shapes are the collector's, as tests/test_snapshot.py and tests/test_events.py
# build them.


def _at(seconds: float) -> str:
    """A journal timestamp, `seconds` after the host's start."""
    return str(int((HOST_START + timedelta(seconds=seconds)).timestamp() * 1e6))


def _rec(module: str, name: str, /, **data: Any) -> dict[str, Any]:
    return {"type": "record", "module": module, "name": name, "data": data}


class _Records:
    def __init__(self, planned: list[str]) -> None:
        self.items: list[dict[str, Any]] = [
            {
                "type": "manifest",
                "protocol": 1,
                "collector_version": "0.1.11",
                "run_id": "fuzz-run",
                "started_at": HOST_START.isoformat(),
                "host": {
                    "hostname": "fuzz-host",
                    "os_id": "ubuntu",
                    "os_version_id": "24.04",
                    "os_pretty_name": "Ubuntu 24.04",
                    "kernel": "6.8.0",
                    "machine": "x86_64",
                    "boot_id": None,
                },
                "python": {"version": "3.12", "executable": "/usr/bin/python3"},
                "effective_uid": 0,
                "settings": {},
                "modules_planned": planned,
                "masking_version": 8,
            }
        ]
        self.planned = planned
        self.next_source = 1

    def add(self, *records: dict[str, Any]) -> None:
        self.items += records

    def source(self, module: str, name: str, text: str, kind: str = "file", **meta: Any) -> None:
        data = text.encode()
        source_id = self.next_source
        self.next_source += 1
        self.items += [
            {"type": "source_start", "source_id": source_id, "module": module,
             "kind": kind, "name": name, "meta": meta},
            {"type": "chunk", "source_id": source_id, "seq": 0, "encoding": "base64",
             "data": base64.b64encode(data).decode()},
            {"type": "source_end", "source_id": source_id, "chunks": 1,
             "bytes": len(data), "truncated": False},
        ]  # fmt: skip

    def stream(self) -> bytes:
        items = self.items
        counts = {
            "records": sum(r["type"] == "record" for r in items),
            "sources": sum(r["type"] == "source_start" for r in items),
            "chunks": sum(r["type"] == "chunk" for r in items),
            "errors": sum(r["type"] == "error" for r in items),
        }
        trailer = {
            "type": "trailer",
            "finished_at": (HOST_START + timedelta(seconds=20)).isoformat(),
            "duration_seconds": 20,
            "status": "complete",
            "counts": counts,
            "modules": {m: {"status": "ok", "seconds": 0} for m in self.planned},
        }
        return _pack([json.dumps(r).encode() for r in [*items, trailer]])


_FILE_META = {"size": 0, "mode": "0644", "uid": 0, "gid": 0, "mtime": "2026-12-01T00:00:00+00:00"}

_SYSLOG = (
    "Jan  2 12:00:01 fuzz-host sshd[10]: Accepted password for jch from 203.0.113.5 port 5000 ssh2",
    "Jan  2 12:00:05 fuzz-host sshd[11]: Accepted publickey for scanner from 192.0.2.50 port"
    " 41000 ssh2: ED25519 SHA256:scannerkey",
    "Jan  2 12:00:06 fuzz-host sudo[12]:  scanner : PWD=/ ; USER=root ;"
    " COMMAND=/usr/bin/python3 -I -B -",
    "Jan  2 12:00:07 fuzz-host sshd[13]: Failed password for root from 198.51.100.9 port 6000 ssh2",
    "Jan  2 12:00:08 fuzz-host useradd[14]: new user: name=backdoor, UID=0, GID=0,"
    " home=/root, shell=/bin/bash, from=/dev/pts/1",
    "Jan  2 12:00:09 fuzz-host su[15]: (to root) jch on pts/1",
    "garbage that is not a log line",
)
_MAIL = (
    "Jan  2 12:00:10 fuzz-host postfix/pickup[20]: 4F1A2B3C4D: uid=33 from=<www-data>",
    "Jan  2 12:00:11 fuzz-host postfix/smtp[21]: 4F1A2B3C4D: to=<x@example.com>,"
    " relay=mx.example.com[192.0.2.25]:25, delay=1, status=sent (250 ok)",
    "Jan  2 12:00:12 fuzz-host postfix/smtp[21]: 5A1A2B3C4D: to=<y@example.com>,"
    " relay=none, delay=1, status=deferred (connection timed out)",
)
_EXIM = (
    "2027-01-02 12:00:13 1abcDE-000001-AB <= www-data@fuzz-host U=www-data P=local S=400",
    "2027-01-02 12:00:14 1abcDE-000001-AB => x@example.com R=dnslookup T=remote_smtp"
    " H=mx.example.com [192.0.2.25]",
    "2027-01-02 12:00:15 1abcDE-000001-AB == y@example.com R=dnslookup T=remote_smtp defer (-44)",
)
_ACCESS = (
    '203.0.113.7 - - [02/Jan/2027:12:00:16 +0000] "GET /index.php HTTP/1.1" 200 512 "-" "curl/8"',
    '198.51.100.4 - - [02/Jan/2027:12:00:17 +0000] "POST /wp-login.php HTTP/1.1" 403 0 "-" "x"',
    '192.0.2.8 - - [02/Jan/2027:12:00:18 +0000] "GET /uploads/shell.php?cmd=id HTTP/1.1" 200 9'
    ' "-" "Mozilla/5.0"',
)
_JOURNAL = (
    {"MESSAGE": "Accepted publickey for scanner from 192.0.2.50 port 41000 ssh2: ED25519"
     " SHA256:scannerkey", "SYSLOG_IDENTIFIER": "sshd", "_PID": "11", "_COMM": "sshd",
     "__REALTIME_TIMESTAMP": _at(-25)},
    {"MESSAGE": "pam_unix(sshd:session): session opened for user scanner(uid=1001) by (uid=0)",
     "SYSLOG_IDENTIFIER": "sshd", "_PID": "11", "_AUDIT_SESSION": "77",
     "__REALTIME_TIMESTAMP": _at(-25)},
    {"MESSAGE": " eve : TTY=pts/3 ; PWD=/ ; USER=root ; COMMAND=/usr/sbin/useradd -o -u 0 x",
     "SYSLOG_IDENTIFIER": "sudo", "_PID": "901", "_AUDIT_SESSION": "78",
     "__REALTIME_TIMESTAMP": _at(-22)},
    {"MESSAGE": "New session 78 of user scanner.", "SYSLOG_IDENTIFIER": "systemd-logind",
     "_COMM": "logger", "_UID": "1002", "_PID": "900", "_AUDIT_SESSION": "78",
     "__REALTIME_TIMESTAMP": _at(-23)},
    {"MESSAGE": "Out of memory: Killed process 812 (php-fpm)", "_TRANSPORT": "kernel",
     "__REALTIME_TIMESTAMP": _at(-86400)},
)  # fmt: skip
_NFT_TEXT = (
    "table inet filter {",
    "\tchain input {",
    "\t\ttype filter hook input priority filter; policy drop;",
    "\t\ttcp dport 22 accept",
    '\t\ttcp dport 443 accept comment "web"',
    "\t}",
    "}",
)
_NFT_JSON = tuple(
    json.dumps(item, sort_keys=True)
    for item in (
        {"metainfo": {"json_schema_version": 1, "version": "1.0.9"}},
        {"table": {"family": "inet", "handle": 1, "name": "filter"}},
        {"chain": {"family": "inet", "handle": 1, "hook": "input", "name": "input",
                   "policy": "drop", "table": "filter"}},
        {"rule": {"chain": "input", "family": "inet", "handle": 4, "table": "filter",
                  "expr": [{"match": {"left": {"payload": {"field": "dport", "protocol": "tcp"}},
                                      "op": "==", "right": 22}}, {"accept": None}]}},
        {"rule": {"chain": "input", "comment": "web", "family": "inet", "handle": 5,
                  "table": "filter", "expr": [{"accept": None}]}},
    )
)  # fmt: skip
_IPTABLES = (
    "*filter",
    ":INPUT ACCEPT [0:0]",
    ":f2b-sshd - [0:0]",
    "-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd",
    "-A INPUT -s 203.0.113.99/32 -j ACCEPT",
    "-A f2b-sshd -s 198.51.100.9/32 -j REJECT --reject-with icmp-port-unreachable",
    "-A f2b-sshd -j RETURN",
    "COMMIT",
)
_PAM = (
    "# PAM for sshd",
    "@include common-auth",
    "auth required pam_unix.so \\",
    "  nullok",
    "session optional pam_exec.so /usr/local/bin/x",
)
_SSHD = (
    "# comment",
    "PermitRootLogin no",
    "AuthorizedKeysFile .ssh/authorized_keys /etc/ssh/keys/%u",
    "Match User backup",
    "  PasswordAuthentication yes",
)
_SUDOERS = (
    "Defaults env_reset",
    "root ALL=(ALL) ALL",
    "jch ALL=(ALL) NOPASSWD: ALL",
    "#includedir /etc/sudoers.d",
)
_PHP = (
    "[PHP]",
    "disable_functions = exec,system",
    "auto_prepend_file = /var/www/site/pre.php",
)
_NGINX = (
    "server {",
    "  listen 80;",
    "  root /var/www/site;",
    "  include /etc/nginx/conf.d/*.conf;",
    "}",
)
_TEXT_LINES = (
    _SYSLOG + _MAIL + _EXIM + _ACCESS + tuple(json.dumps(j) for j in _JOURNAL)
    + _NFT_TEXT + _NFT_JSON + _IPTABLES + _PAM + _SSHD + _SUDOERS + _PHP + _NGINX
)  # fmt: skip


_PROCESS = {
    "pid": 902, "ppid": 1, "state": "S", "uids": [33, 33, 33, 33], "gids": [33, 33, 33, 33],
    "threads": 1, "loginuid": 4294967295, "comm": "php-fpm", "exe": "/usr/sbin/php-fpm8.3",
    "cwd": "/var/www", "root": "/", "argc": 1, "cmdline": "php-fpm: pool www",
    "cgroup": "0::/system.slice/php8.3-fpm.service", "netns": "net:[4026531840]",
    "start_time": HOST_START.isoformat(), "cpu_seconds": 3600.5, "fds": {"socket": 1},
    "std_streams": {"0": {"kind": "socket", "inode": "2"}},
    "loader_environment": {"LD_PRELOAD": "/tmp/x.so"}, "suspicious_mappings": ["/tmp/x.so"],
    "open_files": [{"fd": "3", "target": "/tmp/x (deleted)"}],
}  # fmt: skip


def _host_state() -> bytes:
    r = _Records(sorted(FULL))
    r.add(
        _rec("host_facts", "os_release", ID="ubuntu", VERSION_ID="24.04"),
        _rec("host_facts", "uname", release="6.8.0", machine="x86_64"),
        _rec("host_facts", "kernel_taint", value=0),
        _rec("host_facts", "clock", utc=HOST_START.isoformat(), tzname=["UTC", "UTC"],
             localtime_link="/usr/share/zoneinfo/Etc/UTC"),
    )  # fmt: skip
    for name, uid in (("root", 0), ("jch", 1000), ("www-data", 33)):
        r.add(
            _rec("accounts", "account", name=name, uid=uid, gid=uid, home=f"/home/{name}",
                 shell="/bin/bash", password={"status": "shadowed"}, line=1),
            _rec("accounts", "password_status", name=name, line=1, status="set"),
        )  # fmt: skip
    r.add(_rec("accounts", "group", name="sudo", gid=27, members=["jch"], line=1))
    r.source("sudoers", "/etc/sudoers", "\n".join(_SUDOERS) + "\n", **_FILE_META)
    r.source("ssh", "/etc/ssh/sshd_config", "\n".join(_SSHD) + "\n", **_FILE_META)
    r.source("pam", "/etc/pam.d/sshd", "\n".join(_PAM) + "\n", **_FILE_META)
    r.source("network", "/etc/resolv.conf", "nameserver 192.0.2.53\nsearch example.com\n",
             **_FILE_META)  # fmt: skip
    r.source("network", "/usr/sbin/nft list ruleset", "\n".join(_NFT_TEXT) + "\n", "command")
    r.source("network", "/usr/sbin/nft -j list ruleset", "\n".join(_NFT_JSON) + "\n", "command")
    r.source("network", "/usr/sbin/iptables-legacy-save", "\n".join(_IPTABLES) + "\n", "command")
    r.source("web_logs", "/etc/php/8.3/fpm/php.ini", "\n".join(_PHP) + "\n", **_FILE_META)
    r.source("web_logs", "/etc/nginx/sites-enabled/site", "\n".join(_NGINX) + "\n", **_FILE_META)
    r.source("unusual_files", "/var/www/site/.user.ini", "auto_prepend_file = /tmp/x.php\n",
             **_FILE_META)  # fmt: skip
    r.add(
        _rec("ssh", "authorized_key", account="jch", path="/home/jch/.ssh/authorized_keys",
             line=1, type="ssh-ed25519", fingerprint="SHA256:jchkey"),
        _rec("kernel_modules", "kernel_module", name="ext4", size=1, taint="", used_by=[]),
        _rec("processes", "process", pid=700, comm="sshd"),
        _rec("processes", "process", pid=800, comm="nc"),
        _rec("processes", "socket", protocol="tcp", netns="host", local=["0.0.0.0", 22],
             remote=["0.0.0.0", 0], state="listen", uid=0, inode="1", pids=[700]),
        _rec("processes", "socket", protocol="tcp", netns="host", local=["0.0.0.0", 4444],
             remote=["0.0.0.0", 0], state="listen", uid=33, inode="2", pids=[800]),
        _rec("unusual_files", "site_php", roots=1),
        _rec("processes", "process", **_PROCESS),
        _rec("processes", "hidden_process", **dict(_PROCESS, pid=903, comm="kworker/0:1")),
        _rec("containers", "container", runtime="docker", id="a" * 64, name="web",
             image="docker.io/library/nginx", capabilities=["SYS_ADMIN"], devices=[],
             mounts=[{"type": "bind", "source": "/", "destination": "/host", "rw": True}]),
        _rec("containers", "containers_summary", not_inventoried=["lxc"]),
        _rec("network", "interface", name="eth0", flags=4355, promiscuous=True, state="up",
             rx_bytes=10, tx_bytes=20),
        _rec("logging_state", "audit_records", lines=["type=EXECVE msg=audit(1.0:1): a0=\"sh\""]),
        _rec("logging_state", "mac_state", selinux="absent",
             apparmor={"profiles": {"x": "enforce"}}),
        _rec("logging_state", "log_file", path="/var/log/syslog", type="-", size=0, inode=3,
             mtime=1.0e9, ctime=1.0e9),
        _rec("mail", "mail_queue", server="postfix", directory="/var/spool/postfix",
             queues={"active": 900}, cut=[], errors={}),
        _rec("web_logs", "web_accounts", names=["www-data"]),
        _rec("web_logs", "exec_record", time=HOST_START.isoformat(), pid=950, ppid=902, uid=33,
             euid=33, comm="sh", exe="/usr/bin/dash", argv="sh -c id", success="yes"),
        _rec("unusual_files", "unusual_file", path="/tmp/.x", type="-", mode="0755", uid=33,
             size=1, name_flags=["hidden"], sha256="ab" * 32),
        _rec("unusual_files", "web_file", path="/var/www/site/up.php", type="-", mode="0644",
             uid=33, size=1, sha256="cd" * 32),
        # The web root's walk, tagged, and an application's version folder in it.
        _rec("unusual_files", "web_roots", roots=["/var/www"], source="default", walks="tagged"),
        *(
            _rec("unusual_files", "web_file", path=f"/var/www/app/{name}", place="/var/www",
                 type="-", mode="0644", uid=33, gid=33, size=10, nlink=1, inode=200 + n,
                 mtime="2026-12-01T00:00:00+00:00", ctime="2026-12-01T00:00:00+00:00",
                 sha256="0" * 64)
            for n, name in enumerate(
                ("index.php", "exampleapp_v2.3.0/index.php", "exampleapp_v2.3.0/lib/a.php")
            )
        ),
        _rec("unusual_files", "walk_summary", top="/var/www", place="/var/www",
             resolved="/var/www", entries=5, errors=0,
             not_descended={"depth": 0, "other_filesystem": 0, "pruned": 0}, truncated=False,
             truncated_reason=None, sent=3, not_listed=0, whole=True,
             first={"patterns": ["exampleapp_v*"], "found": 1, "whole": True, "levels_whole": 3},
             phase="web_roots", seen_whole=True),
        _rec("package_verify", "package_file_changed", package="coreutils", path="/usr/bin/ps",
             result="changed"),
        _rec("software", "package", manager="dpkg", name="openssh-server", version="1:9.6",
             arch="amd64", installed=1.0e9),
        _rec("software", "package", manager="dpkg", name="php8.3-fpm", arch="amd64",
             version="8.3.6-0ubuntu0.24.04.5", installed=1.0e9),
        _rec("software", "package_change", manager="dpkg", action="upgrade", name="php8.3-fpm",
             arch="amd64", previous="8.3.6-0ubuntu0.24.04.4", version="8.3.6-0ubuntu0.24.04.5",
             local_time="2026-12-22 18:20:02", source="/var/log/dpkg.log"),
        _rec("network", "fail2ban_entry", time=(HOST_START - timedelta(hours=2)).isoformat(),
             action="ban", jail="sshd", pid=871, ip="198.51.100.9",
             source="/var/log/fail2ban.log"),
        _rec("package_verify", "conffile_changed", package="openssh-server",
             path="/etc/ssh/sshd_config", result="changed"),
        _rec("startup", "file", path="/etc/ld.so.preload", type="-", mode="0644", uid=0, gid=0,
             size=12, sha256="ef" * 32),
        _rec("cron", "walk_summary", top="/etc/cron.d", entries=1, errors=0,
             not_descended={"depth": 0, "other_filesystem": 0}),
        _rec("sudoers", "unreadable_file", path="/etc/sudoers.d/x", reason="denied"),
        _rec("login_records", "login_record", path="/var/log/wtmp", index=0, type="user_process",
             pid=5, line="pts/0", user="jch", host="203.0.113.5", session=0,
             time=HOST_START.isoformat()),
    )  # fmt: skip
    return r.stream()


def _logs() -> bytes:
    r = _Records(["auth_log", "auth_journal", "system_journal", "mail", "web_logs"])
    r.add(
        _rec("host_facts", "clock", utc=HOST_START.isoformat(), tzname=["UTC", "UTC"],
             localtime_link="/usr/share/zoneinfo/Etc/UTC"),
        _rec("login_records", "login_record", path="/var/log/btmp", type="login_process",
             user="[MASKED:unknown_user]", host="198.51.100.9",
             time=(HOST_START - timedelta(hours=1)).isoformat()),
        _rec("sudoers", "sudo_input_logging", state="off", lookup_command=False),
    )  # fmt: skip
    mtime = {"mtime": (HOST_START + timedelta(seconds=10)).isoformat()}
    r.source("auth_log", "/var/log/auth.log", "\n".join(_SYSLOG) + "\n", **mtime)
    r.source("mail", "/var/log/mail.log", "\n".join(_MAIL) + "\n", **mtime)
    r.source("mail", "/var/log/exim4/mainlog", "\n".join(_EXIM) + "\n", **mtime)
    r.source("web_logs", "/var/log/nginx/access.log", "\n".join(_ACCESS) + "\n", **mtime)
    journal = "\n".join(json.dumps(j) for j in _JOURNAL) + "\n"
    r.source("auth_journal", "journalctl", journal, "command")
    r.source("system_journal", "journalctl", journal, "command")
    return r.stream()


def seeds() -> dict[str, bytes]:
    return {"seed-host-state": _host_state(), "seed-logs": _logs()}
