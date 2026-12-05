"""Reading a collection's stream as it arrives: checking it against the
protocol, hashing it and summarising it. Kept apart from evidence.py, with
few imports, because each host's stream is read in a process of its own
(child_main, below), so no stream, however hard to read, holds up another
host's collection (GHSA-rxrq-m72j-wm7v)."""

import base64
import hashlib
import json
import os
import sys
from dataclasses import dataclass, field
from typing import Any

from checker.protocol import (
    Error,
    IncompleteStream,
    Manifest,
    ProtocolError,
    SourceEnd,
    SourceStart,
    StreamReader,
    StreamRecord,
    Trailer,
)


def _cut(text: str | None, limit: int) -> str | None:
    return None if text is None else text[:limit]


def _count(value: Any) -> int | None:
    """A count or size from the stream, if it is an ordinary one: a number of
    thousands of digits costs seconds to write out (GHSA-rxrq-m72j-wm7v)."""
    return value if type(value) is int and 0 <= value < 2**63 else None


# The most entries (texts, numbers, list items, keys) _bounded keeps in all:
# `limit` per list or object alone still let nested ones hold millions.
MAX_ENTRIES = 4096


def _bounded(value: Any, limit: int, left: list[int] | None = None) -> Any:
    """`value` with every text in it cut to `limit` characters, every list
    and object to `limit` entries, and MAX_ENTRIES entries in all, in order.
    Called only on the manifest's and trailer's own fields, which nest a few
    levels."""
    if left is None:
        left = [MAX_ENTRIES]
    left[0] -= 1
    if isinstance(value, str):
        return value[:limit]
    if isinstance(value, dict):
        kept = {}
        for k, v in list(value.items())[:limit]:
            if left[0] <= 0:
                break
            kept[k[:limit]] = _bounded(v, limit, left)
        return kept
    if isinstance(value, list):
        items = []
        for v in value[:limit]:
            if left[0] <= 0:
                break
            items.append(_bounded(v, limit, left))
        return items
    return value


@dataclass
class Summary:
    """The shape of a collection, without its content: enough to list and
    check bundles without decrypting them again."""

    manifest: dict[str, Any] | None = None
    trailer: dict[str, Any] | None = None
    sources: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    records: dict[str, int] = field(default_factory=dict)
    dropped: dict[str, int] = field(default_factory=dict)
    # Whether the host's sudo logs its input (plan 2.7): read here, as the
    # stream arrives, so the mail key's gate works without the evidence key.
    sudo_input_logging: str | None = None
    _open: dict[int, dict[str, Any]] = field(default_factory=dict, repr=False)

    # Bounded: a target controls how many sources, errors and record names it
    # sends, so beyond these limits entries are counted, not kept. The bundle
    # itself still holds everything.
    MAX_SOURCES = 10_000
    MAX_ERRORS = 1_000
    MAX_RECORD_NAMES = 1_000
    MAX_MESSAGE = 500
    # Each kept source's texts, and its masked counts, are bounded too: a line
    # may be 16 MiB, and 10,000 sources of that would fill memory
    # (GHSA-fx89-rw83-qx2q).
    MAX_TEXT = 512
    MAX_MASKED_KINDS = 32
    MAX_MODULES = 200

    def _drop(self, kind: str) -> None:
        self.dropped[kind] = self.dropped.get(kind, 0) + 1

    def add(self, record: StreamRecord) -> None:
        if isinstance(record, Manifest):
            # The fields this protocol defines, texts cut: fields a newer
            # collector adds stay in the bundle itself.
            self.manifest = _bounded(
                record.model_dump(mode="json", exclude={"settings", *(record.model_extra or {})}),
                self.MAX_TEXT,
            )
        elif isinstance(record, Trailer):
            trailer = record.model_dump(mode="json", exclude=set(record.model_extra or {}))
            modules = trailer["modules"]
            if len(modules) > self.MAX_MODULES:
                trailer["modules"] = dict(list(modules.items())[: self.MAX_MODULES])
                self.dropped["modules"] = len(modules) - self.MAX_MODULES
            self.trailer = _bounded(trailer, self.MAX_TEXT)
        elif isinstance(record, SourceStart):
            size = record.meta.get("size")
            self._open[record.source_id] = {
                "module": record.module[: self.MAX_TEXT],
                "kind": record.kind,
                "name": record.name[: self.MAX_TEXT],
                "size": _count(size),
            }
        elif isinstance(record, SourceEnd):
            source = self._open.pop(record.source_id, {})
            masked = {
                kind[:64]: _count(count)
                for kind, count in list(record.masked.items())[: self.MAX_MASKED_KINDS]
            }
            source.update(
                bytes=_count(record.bytes),
                truncated=record.truncated,
                truncated_reason=_cut(record.truncated_reason, self.MAX_TEXT),
                masked=masked,
                error=_cut(record.error, self.MAX_TEXT),
            )
            if len(self.sources) < self.MAX_SOURCES:
                self.sources.append(source)
            else:
                self._drop("sources")
        elif isinstance(record, Error):
            if len(self.errors) < self.MAX_ERRORS:
                message = record.message[: self.MAX_MESSAGE]
                module = _cut(record.module, self.MAX_TEXT)
                self.errors.append({"module": module, "message": message})
            else:
                self._drop("errors")
        elif record.type == "record":
            if (record.module, record.name) == ("sudoers", "sudo_input_logging"):
                state = record.data.get("state")
                self.sudo_input_logging = state if state in ("on", "off") else "unknown"
            key = f"{record.module}.{record.name}"[:200]
            if key in self.records or len(self.records) < self.MAX_RECORD_NAMES:
                self.records[key] = self.records.get(key, 0) + 1
            else:
                self._drop("record_names")

    def as_dict(self) -> dict[str, Any]:
        # A source cut off before its end still belongs in the summary.
        unfinished = [
            dict(source, bytes=None, masked=None, truncated=True, truncated_reason="unfinished")
            for source in self._open.values()
        ]
        return {
            "manifest": self.manifest,
            "trailer": self.trailer,
            "sources": self.sources + unfinished,
            "errors": self.errors,
            "records": self.records,
            "dropped": self.dropped,
        }


# The start of an _Observer's problem when reading the stream raised
# something other than a ProtocolError: a bug to fix (fuzz/stream.py).
UNREADABLE = "the stream couldn't be read"


class _Observer:
    """Hashes plaintext and checks it against the protocol as it passes."""

    def __init__(self) -> None:
        self.sha256 = hashlib.sha256()
        self.bytes = 0
        self.reader = StreamReader()
        self.summary = Summary()
        self.problem: str | None = None

    def write(self, data: bytes) -> int:
        self.sha256.update(data)
        self.bytes += len(data)
        if self.problem is None:
            try:
                for record in self.reader.feed(data):
                    self.summary.add(record)
            except ProtocolError as exc:
                self.problem = str(exc)
            except Exception as exc:  # noqa: BLE001 - see below
                # Anything else from a server's stream is still a broken
                # stream, never a collection left unrecorded
                # (GHSA-fx89-rw83-qx2q). The fuzz harness fails on this text.
                self.problem = f"{UNREADABLE}: {type(exc).__name__}"
        return len(data)

    def flush(self) -> None:
        pass

    def status(self) -> str:
        """complete / partial / refused (the collector's own word), or
        incomplete (cut off), broken (breaks the protocol), empty (no data)."""
        if self.problem is not None:
            return "broken"
        if self.bytes == 0:
            return "empty"
        try:
            for record in self.reader.finish():
                self.summary.add(record)
        except IncompleteStream:
            return "incomplete"
        except ProtocolError as exc:
            self.problem = str(exc)
            return "broken"
        except Exception as exc:  # noqa: BLE001 - as in write()
            self.problem = f"{UNREADABLE}: {type(exc).__name__}"
            return "broken"
        return self.summary.trailer["status"]


# --- A host's stream, read in a process of its own --------------------------------
#
# evidence.BundleWriter starts one of these for each host it collects from,
# passes it the stream on its stdin and the bundle's file, and reads one line
# of JSON from its stdout when the stream ends. Run as
#     python -I -c <CHILD_PROGRAM> <package folder> <file descriptor>
#         <recipients as JSON> <memory limit>

# Address space for one reader (passed to it): a stream's lines, its summary
# and the interpreter. A reader peaks at about 35 MiB on a real 30 MiB stream
# (it reads as the stream arrives), and at about 240 MiB on the most a line
# within the protocol's limits can take. A reader that runs out stops with
# its stream broken, and the kernel's out-of-memory killer picks a reader
# before anything else.
MEMORY_LIMIT = 512 * 1024 * 1024

# First, before anything else can be interrupted: stopping a run (the web
# page's Stop, Ctrl-C, systemctl stop) signals the whole process group or
# cgroup, and the reader must outlive that to finish what it was given, so
# the bundle is sealed as far as it got. It still ends: at the end of its
# input, when the parent dies, or by the parent's kill. The package folder
# goes before site-packages (an installed copy there is another version) but
# after the standard library.
# The start of a bundle's problem when its reader failed or ran out of
# memory: its content can't show the status it was given (bundle verify says
# so instead of checking it).
READER_FAILED = "the stream's reader failed"

CHILD_PROGRAM = (
    "import signal; [signal.signal(s, signal.SIG_IGN) for s in "
    "(signal.SIGINT, signal.SIGTERM, signal.SIGHUP)]; "
    "import sys; here = sys.argv.pop(1); "
    "sys.path.insert(next((i for i, p in enumerate(sys.path) "
    "if p.endswith(('site-packages', 'dist-packages'))), len(sys.path)), here); "
    "from checker.bundle_reader import child_main; child_main()"
)


class _Checked:
    """The stream as the encryptor reads it, each piece checked first."""

    def __init__(self, source: Any, observer: "_Observer") -> None:
        self._source = source
        self._observer = observer

    def read(self, size: int = -1) -> bytes:
        data = self._source.read1(size if size > 0 else 64 * 1024)
        if data:
            self._observer.write(data)
        return data


class _Counted:
    """The bundle file, hashed as it is written."""

    def __init__(self, f: Any) -> None:
        self._f = f
        self.sha256 = hashlib.sha256()
        self.bytes = 0

    def write(self, data: bytes) -> int:
        self.sha256.update(data)
        self.bytes += len(data)
        return self._f.write(data)

    def flush(self) -> None:
        self._f.flush()


def _limit_self(memory: int) -> None:
    """Best effort: a limit that can't be set never stops the collection."""
    import resource

    try:
        _, hard = resource.getrlimit(resource.RLIMIT_AS)
        if hard != resource.RLIM_INFINITY:
            memory = min(memory, hard)
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
    except (ValueError, OSError):
        pass  # not allowed here (macOS, a lower hard limit): no limit of its own
    try:
        with open("/proc/self/oom_score_adj", "w") as f:
            f.write("1000")
    except OSError:
        pass  # not Linux, or not allowed
    try:
        os.nice(5)  # the controller's own work (SSH, the event loop) first
    except OSError:
        pass


def _short(value: Any) -> str | None:
    return value[:128] if isinstance(value, str) else None


def child_main() -> None:
    import pyrage
    from pyrage import x25519

    try:
        _limit_self(int(sys.argv[3]))
        fd = int(sys.argv[1])
        keys = [x25519.Recipient.from_str(r) for r in json.loads(sys.argv[2])]
        observer = _Observer()
        with os.fdopen(fd, "wb") as bundle:
            out = _Counted(bundle)
            pyrage.encrypt_io(_Checked(sys.stdin.buffer, observer), out, keys)
            bundle.flush()  # to disk by the parent, out of this process's time limit
        status = observer.status()
        manifest = observer.summary.manifest or {}
        summary = json.dumps(observer.summary.as_dict()).encode()
        problem = observer.problem
        if problem == f"{UNREADABLE}: MemoryError":
            # Out of this process's memory, not a fault of the stream: a
            # check without that limit would read it differently.
            problem = f"{READER_FAILED} (MemoryError)"
        result: dict[str, Any] = {
            "status": status,
            "problem": problem,
            "plaintext_sha256": observer.sha256.hexdigest(),
            "plaintext_bytes": observer.bytes,
            "ciphertext_sha256": out.sha256.hexdigest(),
            "ciphertext_bytes": out.bytes,
            # Only what the controller needs at once, bounded: the rest is in
            # the encrypted summary.
            "run_id": _short(manifest.get("run_id")),
            "collector_version": _short(manifest.get("collector_version")),
            "has_manifest": observer.summary.manifest is not None,
            "sudo_input_logging": observer.summary.sudo_input_logging,
            "summary": base64.b64encode(pyrage.encrypt(summary, keys)).decode("ascii"),
        }
    except BaseException as exc:  # noqa: BLE001 - reported to the parent, by its type
        result = {"failure": type(exc).__name__}
    sys.stdout.buffer.write(json.dumps(result).encode() + b"\n")
    sys.stdout.buffer.flush()
