"""Fuzz harness: the collector's stream, as the controller takes it in.

On a server that has been broken into, root controls every byte of this
stream. It is read exactly as `checker.bundle_reader._Observer` reads it in
each host's reader process while a collection is stored: gzip, JSON Lines
and the protocol's order checked by `checker.protocol.StreamReader`, each
record added to the bundle's summary, the summary written out as JSON. A
`ProtocolError` is the expected answer to a bad stream; any other exception
is a failure, including one the reader catches and records as "the stream
couldn't be read", as is a summary that can't be stored as strict JSON.
The reader process itself (its pipe, memory limit and answer)
is tested by tests/test_fuzz_corpus.py, which runs the corpus through it.

Property: the stream fed in random pieces (as SSH delivers it) gives the same
status, the same records and the same summary as the stream fed whole.

See docs/fuzzing.md and plans/fuzzing-scorecard-plan-2026-12-05.md.
"""

import gzip
import hashlib
import json
import random
import zlib
from datetime import UTC, datetime
from typing import Any

from checker.bundle_reader import UNREADABLE, _Observer
from checker.protocol import (
    PROTOCOL,
    Chunk,
    Counts,
    Error,
    Host,
    Manifest,
    ModuleResult,
    PythonInfo,
    Record,
    SourceEnd,
    SourceStart,
    Trailer,
)

# The longest input libFuzzer builds for this harness. Compressed, so the
# streams behind it can be far larger.
MAX_LEN = 1 << 20


STATUSES = ("complete", "partial", "refused", "incomplete", "broken", "empty")


def outcome(data: bytes) -> tuple[str, str | None]:
    """The stream's status and problem, fed whole."""
    observer = _read_into(_Observer(), [data])
    return observer.status(), observer.problem


def _read_into(observer: _Observer, pieces: list[bytes]) -> _Observer:
    for piece in pieces:
        observer.write(piece)
    return observer


def _read(pieces: list[bytes]) -> tuple[str, str | None, dict[str, Any] | None]:
    """Status, a hash of the records read, and the summary (None when the
    stream is broken: how far it got may differ with where it was cut)."""
    records = hashlib.sha256()
    observer = _Observer()
    add = observer.summary.add

    def counted(record):
        # repr, not JSON: never raises, whatever text the record holds.
        records.update(repr(record).encode("utf-8", "surrogatepass") + b"\n")
        add(record)

    observer.summary.add = counted
    _read_into(observer, pieces)
    status = observer.status()
    if status not in STATUSES:
        raise AssertionError(f"status {status!r}")
    # The reader turns anything unexpected into a broken stream, so a
    # collection is never lost; here it is a failure to find and fix.
    if observer.problem is not None and observer.problem.startswith(UNREADABLE):
        raise AssertionError(observer.problem)
    # Stored as JSON beside the bundle, broken or not (child_main): strict
    # JSON (ASCII, as json.dumps writes it, so any text can be stored).
    summary = observer.summary.as_dict()
    json.dumps(summary, allow_nan=False)
    if observer.problem is not None:
        return status, None, None
    return status, records.hexdigest(), summary


def _pieces(data: bytes) -> list[bytes]:
    # Split points drawn from the input itself, so a failure reproduces.
    rng = random.Random(zlib.crc32(data))  # noqa: S311 (not for security)
    pieces, at = [], 0
    while at < len(data):
        size = rng.choice((1, 2, 7, 64, 1000, 65536))
        pieces.append(data[at : at + size])
        at += size
    return pieces


def one_input(data: bytes) -> None:
    whole = _read([data])
    pieced = _read(_pieces(data))
    if whole != pieced:
        raise AssertionError(f"fed whole: {whole[0]}; fed in pieces: {pieced[0]}")


# --- The mutator ----------------------------------------------------------------
#
# Random bytes almost never get past the gzip check, so most mutations unpack
# the stream, change its records and pack it again. A repair step then makes
# the chunk numbers and the trailer's counts agree again (most of the time),
# so the changed records reach everything behind the order checks.

_UNPACK_LIMIT = 8 << 20
_DEEP = "__fuzz_deep__"
# Written with chr(): never as a character or an escape a tool might turn
# into the real one (AGENTS.md).
_TEXTS: tuple[str, ...] = (
    "",
    " ",
    "x" * 4096,
    "\n",
    chr(0),
    chr(0xDCFF),  # a lone surrogate
    chr(0x202E),  # right-to-left override
    "../../etc/passwd",
    "1" * 25,  # digits in text: allowed, unlike a number that long
    "[" * 100_001,  # brackets in text: not structure
    '\\"' * 1000,  # escaped quotes, which a scan for strings must skip
)
_VALUES: tuple[Any, ...] = (
    None,
    True,
    False,
    0,
    -1,
    1,
    2**31,
    2**63,
    2**64 + 1,
    -(2**63) - 1,
    10**20,  # 21 digits: refused
    -(10**20),
    10**19,  # 20 digits: read
    1e308,
    -0.0,
    *_TEXTS,
    "2026-02-30T25:61:61Z",
    "1970-01-01T00:00:00",
    "9999-12-31T23:59:59+14:00",
    [],
    {},
    [None],
    {"": None},
    _DEEP,
)
_TYPES = ("manifest", "record", "source_start", "chunk", "source_end", "error", "trailer")


def _unpack(data: bytes) -> list[bytes] | None:
    try:
        inflate = zlib.decompressobj(wbits=31)
        text = inflate.decompress(data, _UNPACK_LIMIT)
    except zlib.error:
        return None
    if inflate.unconsumed_tail:
        return None
    return [line for line in text.split(b"\n") if line]


def _pack(lines: list[bytes]) -> bytes:
    packed = gzip.compress(b"\n".join(lines) + b"\n", compresslevel=1, mtime=0)
    # The header's system byte varies with the Python version (3.12 writes
    # 255, later ones what zlib says); fixed, so the seeds are the same
    # bytes wherever they're made.
    return packed[:9] + b"\xff" + packed[10:]


def _paths(value: Any, limit: int = 10_000) -> list[tuple]:
    """Paths to values inside `value`, at most `limit` of them. Iterative:
    the records it walks may nest deeper than Python recurses."""
    found: list[tuple] = []
    pending: list[tuple[tuple, Any]] = [((), value)]
    while pending and len(found) < limit:
        path, item = pending.pop()
        found.append(path)
        if isinstance(item, dict):
            pending.extend(((*path, key), child) for key, child in item.items())
        elif isinstance(item, list):
            pending.extend(((*path, index), child) for index, child in enumerate(item))
    return found


def _dumps(value: Any, rng: random.Random) -> bytes:
    text = json.dumps(value)
    # Nesting deeper than json.dumps itself would go.
    depth = rng.choice((50, 1000, 100_000))
    return text.replace(json.dumps(_DEEP), "[" * depth + "]" * depth).encode(
        "utf-8", "surrogatepass"
    )


def _change_json(rng: random.Random, line: bytes) -> bytes | None:
    try:
        return _change_json_or_raise(rng, line)
    except RecursionError:  # json.dumps on a value nested deeper than it goes
        return None


def _change_json_or_raise(rng: random.Random, line: bytes) -> bytes | None:
    try:
        value = json.loads(line)
    except (ValueError, RecursionError):  # the mutator's own deep nesting
        return None
    paths = _paths(value)
    path = rng.choice(paths)
    choice = rng.random()
    if not path:
        value = rng.choice(_VALUES)
    else:
        parent = value
        for key in path[:-1]:
            parent = parent[key]
        key = path[-1]
        if choice < 0.15:
            del parent[key]
        elif choice < 0.25 and isinstance(parent, dict):
            parent[rng.choice(("type", "data", "meta", "name", "x", key + "_"))] = rng.choice(
                _VALUES
            )
        elif choice < 0.35 and key == "type":
            parent[key] = rng.choice(_TYPES)
        elif choice < 0.5 and isinstance(parent[key], str):
            text = parent[key]
            at = rng.randrange(len(text) + 1)
            parent[key] = text[:at] + rng.choice(_TEXTS) + text[at:]
        elif (
            choice < 0.6
            and isinstance(parent[key], int | float)
            and not isinstance(parent[key], bool)
        ):
            parent[key] = parent[key] + rng.choice((-1, 1, -(2**32), 2**32))
        else:
            parent[key] = rng.choice(_VALUES)
    return _dumps(value, rng)


def _repair(lines: list[bytes]) -> list[bytes]:
    """Chunk numbers, chunk counts and the trailer's counts made to agree with
    the records as they now stand. Lines that aren't JSON objects are kept."""
    counts = {"records": 0, "sources": 0, "chunks": 0, "errors": 0}
    seq: dict[Any, int] = {}
    out = []
    for line in lines:
        try:
            value = json.loads(line)
        except (ValueError, RecursionError):  # the mutator's own deep nesting
            out.append(line)
            continue
        if not isinstance(value, dict):
            out.append(line)
            continue
        kind = value.get("type")
        source = value.get("source_id")
        if kind == "record":
            counts["records"] += 1
        elif kind == "error":
            counts["errors"] += 1
        elif kind == "source_start":
            counts["sources"] += 1
            if isinstance(source, int):
                seq[source] = 0
        elif kind == "chunk" and isinstance(source, int):
            counts["chunks"] += 1
            value["seq"] = seq.get(source, 0)
            seq[source] = value["seq"] + 1
        elif kind == "source_end" and isinstance(source, int):
            value["chunks"] = seq.get(source, 0)
        elif kind == "trailer" and isinstance(value.get("counts"), dict):
            value["counts"].update(counts)
        try:
            out.append(json.dumps(value).encode("utf-8", "surrogatepass"))
        except RecursionError:
            out.append(line)
    return out


def mutate(data: bytes, max_size: int, seed: int, mutate_bytes) -> bytes:
    """libFuzzer's custom mutator. `mutate_bytes(data, max_size)` is libFuzzer's
    own byte mutation (atheris.Mutate), passed in so this file runs without
    atheris."""
    rng = random.Random(seed)  # noqa: S311 (not for security)
    lines = _unpack(data)
    if lines is None or not lines or rng.random() < 0.05:
        return mutate_bytes(data, max_size)
    choice = rng.random()
    at = rng.randrange(len(lines))
    if choice < 0.55:
        changed = _change_json(rng, lines[at])
        lines[at] = changed if changed is not None else mutate_bytes(lines[at], len(lines[at]) + 64)
    elif choice < 0.7:
        lines[at] = mutate_bytes(lines[at], len(lines[at]) + 64)
    elif choice < 0.8:
        lines.insert(rng.randrange(len(lines) + 1), lines[at])
    elif choice < 0.9 and len(lines) > 1:
        del lines[at]
    else:
        other = rng.randrange(len(lines))
        lines[at], lines[other] = lines[other], lines[at]
    if rng.random() < 0.8:
        lines = _repair(lines)
    packed = _pack(lines)
    return packed if len(packed) <= max_size else mutate_bytes(data, max_size)


# --- Seeds ------------------------------------------------------------------------
#
# Made up, never from a real server: every record type and field the protocol
# defines, in the shapes the real collector sends.


def _stream(records: list[Any]) -> bytes:
    return _pack([r.model_dump_json(exclude_none=False).encode() for r in records])


def seeds() -> dict[str, bytes]:
    started = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
    manifest = Manifest(
        type="manifest",
        protocol=PROTOCOL,
        collector_version="0.1.9",
        run_id="run-fuzz",
        started_at=started,
        host=Host(
            hostname="fuzz-host",
            os_id="ubuntu",
            os_version_id="24.04",
            os_pretty_name="Ubuntu 24.04.3 LTS",
            kernel="6.8.0-90-generic",
            machine="x86_64",
            boot_id="00000000-0000-4000-8000-000000000000",
        ),
        python=PythonInfo(version="3.12.3", executable="/usr/bin/python3"),
        effective_uid=0,
        settings={"run_id": "run-fuzz", "modules": ["host_facts", "auth_log", "sudoers"]},
        modules_planned=["host_facts", "auth_log", "sudoers"],
        masking_version=8,
    )

    def trailer(records: int, sources: int, chunks: int, errors: int, status="complete"):
        return Trailer(
            type="trailer",
            finished_at=datetime(2026, 12, 1, 9, 0, 12, tzinfo=UTC),
            duration_seconds=12.5,
            status=status,
            counts=Counts(records=records, sources=sources, chunks=chunks, errors=errors),
            modules={
                "host_facts": ModuleResult(status="ok", seconds=0.1),
                "auth_log": ModuleResult(status="ok", seconds=2.0),
                "sudoers": ModuleResult(status="timeout", seconds=30.0),
            },
            resources={"max_rss_kib": 41000, "cpu_seconds": 3.2},
        )

    log = SourceStart(
        type="source_start",
        source_id=1,
        module="auth_log",
        kind="file",
        name="/var/log/auth.log",
        meta={"size": 120, "mtime": "2026-12-01T08:59:00+00:00", "inode": 1234},
    )
    log_lines = [
        Chunk(
            type="chunk",
            source_id=1,
            seq=0,
            encoding="utf-8",
            data="2026-12-01T08:58:01+00:00 fuzz-host sshd[811]: Accepted publickey for "
            "admin from 192.0.2.10 port 50122 ssh2: ED25519 SHA256:AAAA\n",
        ),
        Chunk(type="chunk", source_id=1, seq=1, encoding="base64", data="/3Rlc3QK"),
    ]
    log_end = SourceEnd(
        type="source_end",
        source_id=1,
        chunks=2,
        bytes=120,
        truncated=False,
        masked={"password": 1},
    )
    command = SourceStart(
        type="source_start", source_id=2, module="host_facts", kind="command", name="ss -tlnp"
    )
    command_out = Chunk(
        type="chunk", source_id=2, seq=0, encoding="utf-8", data="LISTEN 0 4096 0.0.0.0:22\n"
    )
    command_end = SourceEnd(
        type="source_end",
        source_id=2,
        chunks=1,
        bytes=25,
        truncated=True,
        truncated_reason="source_bytes",
        exit_code=-9,
        stderr="ss: warning\n",
        stderr_truncated=True,
    )
    proc = SourceStart(
        type="source_start", source_id=3, module="host_facts", kind="proc", name="/proc/1/cmdline"
    )
    proc_end = SourceEnd(
        type="source_end", source_id=3, chunks=0, bytes=0, truncated=False, error="EACCES"
    )
    record = Record(
        type="record",
        module="sudoers",
        name="sudo_input_logging",
        data={"state": "off", "files": ["/etc/sudoers"]},
    )
    other = Record(
        type="record",
        module="host_facts",
        name="uptime",
        data={"seconds": 86400.5, "nested": {"list": [1, "two", None]}},
    )
    error = Error(type="error", module="sudoers", message="timed out after 30 s")
    return {
        "seed-minimal": _stream([manifest, trailer(0, 0, 0, 0)]),
        "seed-every-record": _stream(
            [
                manifest,
                log,
                *log_lines,
                log_end,
                command,
                command_out,
                command_end,
                proc,
                proc_end,
                record,
                other,
                error,
                trailer(2, 3, 3, 1, status="partial"),
            ]
        ),
        "seed-refused": _stream(
            [
                manifest,
                Error(type="error", module=None, message="not root"),
                trailer(0, 0, 0, 1, status="refused"),
            ]
        ),
        # Cut in the packed bytes, so how much text survives depends on the
        # compressor; the seeds test compares what unpacks, which zlib and
        # zlib-ng agree on today. If this seed changes, check it under both.
        "seed-cut-off": _stream([manifest, log, log_lines[0]])[:-12],
    }
