"""Reading a collection's stream as it arrives: checking it against the
protocol, hashing it and summarising it. Kept apart from evidence.py, with
few imports, because each host's stream is read in a process of its own
(bundle_child.py), so no stream, however hard to read, holds up another
host's collection (GHSA-rxrq-m72j-wm7v)."""

import hashlib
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


def _bounded(value: Any, limit: int) -> Any:
    """`value` with every text in it cut to `limit` characters, and every
    list and object to `limit` entries. Called only on the manifest's and
    trailer's own fields, which nest a few levels."""
    if isinstance(value, str):
        return value[:limit]
    if isinstance(value, dict):
        return {k[:limit]: _bounded(v, limit) for k, v in list(value.items())[:limit]}
    if isinstance(value, list):
        return [_bounded(v, limit) for v in value[:limit]]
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
                "size": size if type(size) is int and size >= 0 else None,
            }
        elif isinstance(record, SourceEnd):
            source = self._open.pop(record.source_id, {})
            masked = {
                kind[:64]: count
                for kind, count in list(record.masked.items())[: self.MAX_MASKED_KINDS]
            }
            source.update(
                bytes=record.bytes,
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
        # Set by BundleWriter.seal: a write still reading when the bundle is
        # sealed (its collection timed out or was stopped) stops summarising
        # at its next record.
        self.stopping = False
        self.cut_short = False

    def write(self, data: bytes) -> int:
        self.sha256.update(data)
        self.bytes += len(data)
        if self.problem is None:
            try:
                for record in self.reader.feed(data):
                    # Cut short by the seal: the rest is still checked, so the
                    # status is of every byte hashed, as verify finds it, but
                    # no longer summarised.
                    if self.stopping:
                        self.cut_short = True
                    else:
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
                if not self.cut_short:
                    self.summary.add(record)
        except IncompleteStream:
            return "incomplete"
        except ProtocolError as exc:
            self.problem = str(exc)
            return "broken"
        except Exception as exc:  # noqa: BLE001 - as in write()
            self.problem = f"{UNREADABLE}: {type(exc).__name__}"
            return "broken"
        # The reader's trailer: a stream cut short has none in its summary.
        return self.reader.checker.trailer.status
