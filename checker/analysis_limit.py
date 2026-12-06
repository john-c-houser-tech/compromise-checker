"""Each host's analysis in a process of its own, stopped past a time limit
(plans/analysis-time-limit-plan-2026-12-06.md; John, 2026-12-06).

A collection is the host's own text, and a pattern nobody has found slow yet
could make its analysis run for hours (GHSA-385g-frwq-wq4j), holding up a
scheduled run and every host after it. Here the analysis runs in a process
started for it, which is killed once its time (`analysis.minutes_per_host`)
is up: whatever it was doing, a regular expression or code that never checks
for signals. The host is then not analysed, and says why; the others are.
The stop is kept with the bundle (Store.stopped), and later analyses leave
that bundle out (checker.baseline.usable_bundles).

The child is started as the stream's reader is (checker.bundle_reader):
    python -I -c <CHILD_PROGRAM> <package folder>
isolated, so nothing in the folder it was started from, or in the
environment, is imported into a process that holds the evidence key. The
job goes to its stdin and the answer comes from its stdout, each a pickle
behind its length. Its stdin stays open while it runs, so it ends when this
process does, however that ends."""

from __future__ import annotations

import contextlib
import os
import pickle
import selectors
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pyrage import x25519

from checker import __version__, assess
from checker.database import DATABASE_ERRORS
from checker.evidence import (
    ANALYSIS_STOPPED,
    EvidenceError,
    Store,
    load_config,
    store_unreadable,
)

DEFAULT_MINUTES = 15
# Tests analyse in their own process, so that their fakes and patches apply
# (tests/conftest.py); tests/test_analysis_limit.py runs the real child.
IN_PROCESS = False
# Once the result is in, the child has only to exit; past this it's killed.
_EXIT_SECONDS = 30
# An error's text, as the child sends it back: enough to say what went wrong.
_ERROR_TEXT = 2000
# The most one message may be: an assessment's findings and excerpts are
# bounded (checker.assess), and far smaller than this.
RESULT_LIMIT = 256 * 1024 * 1024
_LENGTH = struct.Struct(">Q")

# First, before anything else can be interrupted: Ctrl-C, the web page's Stop
# and systemctl stop signal the whole process group or cgroup, and the parent
# kills the child itself once it gives up on it. The package folder goes
# before site-packages (an installed copy there is another version) but after
# the standard library.
CHILD_PROGRAM = (
    "import signal; [signal.signal(s, signal.SIG_IGN) for s in "
    "(signal.SIGINT, signal.SIGTERM, signal.SIGHUP)]; "
    "import sys; here = sys.argv.pop(1); "
    "sys.path.insert(next((i for i, p in enumerate(sys.path) "
    "if p.endswith(('site-packages', 'dist-packages'))), len(sys.path)), here); "
    "from checker.analysis_limit import child_main; child_main()"
)


class AnalysisStopped(EvidenceError):
    """The analysis was stopped: past its own limit (`limit`, as words), or,
    with `run_out`, because the run's time ran out first (checker.schedule's
    ANALYSIS_DEADLINE). Only the first is kept with the bundle."""

    def __init__(self, text: str, limit: str, run_out: bool = False) -> None:
        super().__init__(text)
        self.limit = limit
        self.run_out = run_out


class AnalysisFailed(EvidenceError):
    """The analysis's process failed: an error other than an EvidenceError,
    or the process ended without a result."""


@dataclass
class Verifying:
    """What the PAM check's verifier is made from (checker.official.verifier_for),
    since a verifier can't be passed to another process: the settings, the
    tool's folder, whether only what's kept here is used, and the run's clock
    for downloads (checker.verify.fetch.RunClock), shared by its hosts."""

    settings: Any
    home: Path
    cached_only: bool = False
    run: Any = None


@dataclass
class _Job:
    store: tuple[Path, str | None, bool]
    host: str
    identity: str
    recipients: list[str]
    bundle_id: str
    prior: tuple[float, str]
    whitelist: Any
    packs: list | None
    pack_problems: list[str] | None
    verify: Any
    home: Path | None
    cached_only: bool
    # The run's download clock: its whole time, and what was used before.
    run_seconds: float | None
    run_used: float


def minutes_for(store: Store) -> int:
    """The limit, from the settings beside the store, as its database address is
    found (Store); the default when there are none to read."""
    path = store.opened_with[0]
    try:
        return load_config(path.parent).analysis.minutes_per_host
    except (EvidenceError, OSError, ValueError, yaml.YAMLError):
        return DEFAULT_MINUTES


def _minutes(minutes: float) -> str:
    return f"{minutes:g} minute{'s' if minutes != 1 else ''}"


def analyze(
    store: Store,
    host: str,
    identity: x25519.Identity,
    recipients: list[str],
    bundle_id: str | None = None,
    prior: tuple[float, str] = (assess.DEFAULT_PRIOR, "default"),
    whitelist: Any = None,
    packs: list | None = None,
    pack_problems: list[str] | None = None,
    verifying: Verifying | None = None,
    seconds: float | None = None,
    until: float | None = None,
) -> dict[str, Any]:
    """checker.assess.analyze, in a process of its own, stopped after `seconds`
    (by default the settings' analysis.minutes_per_host), and no later than
    `until` (a time.monotonic() time), the run's own deadline, if given.
    Returns the stored assessment; raises AnalysisStopped once stopped, the
    EvidenceError the analysis raised, or AnalysisFailed for any other
    failure."""
    if IN_PROCESS:
        return assess.analyze(
            store, host, identity, recipients, bundle_id, prior, whitelist, packs, pack_problems,
            verifier=_verifier(verifying, verifying.run if verifying else None),
        )  # fmt: skip
    from checker.baseline import _pick

    # Named here, so that a stop is kept with the bundle it stopped.
    bundle_id = _pick(store, host, bundle_id)["id"]
    if seconds is None:
        minutes = minutes_for(store)
        seconds, limit = minutes * 60, _minutes(minutes)
    else:
        limit = f"{seconds:g} seconds"
    run_out = False
    if until is not None and until - time.monotonic() < seconds:
        seconds, run_out = max(until - time.monotonic(), 0.0), True
    run = verifying.run if verifying else None
    job = _Job(
        store=store.opened_with,
        host=host,
        identity=str(identity),
        recipients=list(recipients),
        bundle_id=bundle_id,
        prior=prior,
        whitelist=whitelist,
        packs=packs,
        pack_problems=pack_problems,
        verify=verifying.settings if verifying else None,
        home=verifying.home if verifying else None,
        cached_only=verifying.cached_only if verifying else False,
        run_seconds=run.seconds if run is not None else None,
        run_used=run.used if run is not None else 0.0,
    )
    answer, used, code, reading = _run_child(job, seconds)
    if run is not None:
        run.used += used  # downloads count, however the analysis ended
    if answer is None and code is None:
        if run_out:
            raise AnalysisStopped(
                "the analysis was stopped because the run's time ran out", limit, run_out=True
            )
        # Kept with the bundle analysed, and with an earlier one if it was
        # stopped reading that (a previous bundle or the baseline, read again
        # after a parser change): later analyses leave both out (D3).
        with contextlib.suppress(EvidenceError, OSError, *DATABASE_ERRORS):
            store.custody(bundle_id, ANALYSIS_STOPPED, {"limit": limit})
            if reading is not None and reading != bundle_id:
                store.custody(
                    reading, ANALYSIS_STOPPED, {"limit": limit, "reading it for": bundle_id}
                )
        raise AnalysisStopped(
            f"the analysis was stopped after {limit} (analysis.minutes_per_host)."
            " Someone in control of the server can make a collection take this long:"
            " check this server",
            limit,
        )
    if answer is None:
        raise AnalysisFailed(f"the analysis's process ended without a result (exit code {code})")
    kind, value = answer
    if kind == "done":
        return value
    if kind == "evidence":
        raise EvidenceError(value)
    raise AnalysisFailed(f"the analysis failed: {value}")


def _start() -> subprocess.Popen:
    return subprocess.Popen(  # noqa: S603 - our own interpreter and program
        [
            sys.executable,
            "-I",
            "-c",
            CHILD_PROGRAM,
            # Not resolved: the same link as sys.executable's (an update
            # moves it), so both are the same version.
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        bufsize=0,
    )


def _run_child(
    job: _Job, seconds: float
) -> tuple[tuple[str, Any] | None, float, int | None, str | None]:
    """Runs the job in a child for at most `seconds`. Returns its answer (or
    None), the download seconds it said it used, its exit code (None if it
    was stopped at the limit) and the bundle it was reading then, if any."""
    ends = time.monotonic() + seconds
    child = _start()
    answer, used, stopped, reading, since = None, 0.0, False, None, 0.0
    try:
        body = pickle.dumps((__version__, pickle.dumps(job)))
        payload = memoryview(_LENGTH.pack(len(body)) + body)
        with contextlib.suppress(OSError):  # it ended already: its exit code says so
            while payload:  # all of it, though a signal cut a write short
                payload = payload[child.stdin.write(payload) :]
        frames = _Frames(child.stdout.fileno())
        with selectors.DefaultSelector() as waiting:
            waiting.register(frames.fd, selectors.EVENT_READ)
            while answer is None:
                left = ends - time.monotonic()
                if left <= 0:
                    stopped = True
                    break
                if not waiting.select(left):
                    continue
                messages = frames.read()
                if messages is None:
                    break  # it ended, or said more than an answer can be
                for message in messages:
                    if message[0] == "used":
                        used = message[1]
                    elif message[0] == "reading":
                        reading, since = message[1], time.monotonic()
                    else:
                        answer, used = message[:2], message[2]
    finally:
        with contextlib.suppress(OSError):
            child.stdin.close()  # its cue to end, if it hasn't
        if answer is not None:
            with contextlib.suppress(subprocess.TimeoutExpired):
                child.wait(_EXIT_SECONDS)
        if child.poll() is None:
            child.kill()
        code = child.wait()
        child.stdout.close()
    # The bundle being read is to blame only if the time went into reading it
    # (D6; John, 2026-12-06): half the limit or more, where an honest bundle
    # takes seconds. Otherwise a collection that takes almost all of it itself
    # could have an honest earlier one (its baseline, say) blamed in its place.
    if not stopped or reading is None or time.monotonic() - since < seconds / 2:
        reading = None
    return answer, used, None if stopped else code, reading


class _Frames:
    """Messages from the child's stdout: each a pickle behind its length."""

    def __init__(self, fd: int) -> None:
        self.fd = fd
        self.buffer = bytearray()

    def read(self) -> list[tuple] | None:
        """The messages now whole; None at the end, or past RESULT_LIMIT."""
        piece = os.read(self.fd, 1024 * 1024)
        if not piece:
            return None
        self.buffer += piece
        messages = []
        while len(self.buffer) >= _LENGTH.size:
            (length,) = _LENGTH.unpack_from(self.buffer)
            if length > RESULT_LIMIT:
                return None
            if len(self.buffer) < _LENGTH.size + length:
                break
            body = bytes(self.buffer[_LENGTH.size : _LENGTH.size + length])
            del self.buffer[: _LENGTH.size + length]
            messages.append(pickle.loads(body))  # noqa: S301 - our own child's answer
        return messages


def _verifier(verifying: Verifying | None, run: Any) -> Any:
    if verifying is None:
        return None
    from checker.official import verifier_for

    return verifier_for(
        verifying.settings, verifying.home, cached_only=verifying.cached_only, run=run
    )


# --- The child -----------------------------------------------------------------------


class _Sender:
    """Messages to the parent, one at a time (downloads run in threads), on
    what was stdout. Stdout itself is then nothing, so a stray print can't
    break a message."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.out = os.fdopen(os.dup(1), "wb", buffering=0)
        nothing = os.open(os.devnull, os.O_WRONLY)
        os.dup2(nothing, 1)
        os.close(nothing)

    def send(self, message: tuple) -> None:
        body = pickle.dumps(message)
        view = memoryview(_LENGTH.pack(len(body)) + body)
        with self.lock:
            while view:
                view = view[self.out.write(view) :]


def _read_exactly(length: int) -> bytes:
    """From stdin's own file descriptor: a buffered reader would still hold
    its lock in the watching thread when the interpreter ends, and abort it."""
    pieces, left = [], length
    while left:
        piece = os.read(0, min(left, 1024 * 1024))
        if not piece:
            raise EOFError
        pieces.append(piece)
        left -= len(piece)
    return b"".join(pieces)


def _end_with_parent() -> None:
    """Waits for the end of stdin: the parent closed it, or ended."""
    with contextlib.suppress(OSError):
        while os.read(0, 4096):
            pass
    os._exit(1)


def child_main() -> None:
    """The analysis, in the process started for it: sends ("used", download
    seconds so far) as downloads are made, ("reading", a bundle's id, then
    None) around reading each bundle, then ("done", the assessment,
    seconds), ("evidence", its text, seconds) or ("failed", the error's type
    and text, seconds)."""
    from checker.verify.fetch import RunClock

    sender = _Sender()
    try:
        (length,) = _LENGTH.unpack(_read_exactly(_LENGTH.size))
        version, packed = pickle.loads(_read_exactly(length))  # noqa: S301 - from our parent
    except (EOFError, OSError, pickle.UnpicklingError, ValueError, TypeError):
        os._exit(1)
    threading.Thread(target=_end_with_parent, daemon=True).start()
    if version != __version__:
        # Its job was made by another version's classes.
        text = f"the checker was updated during this run (to {__version__}): analyse it again"
        sender.send(("failed", text, 0.0))
        os._exit(0)

    class Clock(RunClock):
        """The run's clock, each use told to the parent as it's made, so
        downloads count even if this process is stopped before it answers."""

        def __init__(self, seconds: float, used: float) -> None:
            self.seconds = seconds
            self.start = self._used = used

        @property
        def used(self) -> float:
            return self._used

        @used.setter
        def used(self, value: float) -> None:
            self._used = value
            sender.send(("used", value - self.start))

        def spent(self) -> float:
            return self._used - self.start

    import checker.analysis

    checker.analysis.READING = lambda bundle_id: sender.send(("reading", bundle_id))
    run = None
    try:
        job: _Job = pickle.loads(packed)  # noqa: S301 - from our parent
        if job.run_seconds is not None:
            run = Clock(job.run_seconds, job.run_used)
        path, url, read_only = job.store
        store = Store(path, read_only=read_only, url=url)
        try:
            verifying = (
                Verifying(job.verify, job.home, job.cached_only, run)
                if job.verify is not None
                else None
            )
            result = assess.analyze(
                store, job.host, x25519.Identity.from_str(job.identity), job.recipients,
                job.bundle_id, job.prior, job.whitelist, job.packs, job.pack_problems,
                verifier=_verifier(verifying, run),
            )  # fmt: skip
        finally:
            store.close()
        message = ("done", result)
    except EvidenceError as exc:
        message = ("evidence", str(exc)[:_ERROR_TEXT])
    except DATABASE_ERRORS as exc:
        # As checker.cli says it: a database's own words can name its server.
        message = ("evidence", store_unreadable(exc)[:_ERROR_TEXT])
    except Exception as exc:  # noqa: BLE001 - sent back, the parent decides
        message = ("failed", f"{type(exc).__name__}: {exc}"[:_ERROR_TEXT])
    sender.send((*message, run.spent() if run is not None else 0.0))
    # Ended here, not by the interpreter: its store is closed and its answer
    # sent, and the thread watching stdin is still reading.
    os._exit(0)
