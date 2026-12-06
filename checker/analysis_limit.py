"""Each host's analysis in a process of its own, stopped past a time limit
(plans/analysis-time-limit-plan-2026-12-06.md; John, 2026-12-06).

A collection is the host's own text, and a pattern nobody has found slow yet
could make its analysis run for hours (GHSA-385g-frwq-wq4j), holding up a
scheduled run and every host after it. Here the analysis runs in a process
started for it, which is killed once its time (`analysis.minutes_per_host`)
is up: whatever it was doing, a regular expression or code that never checks
for signals. The host is then not analysed, and says why; the others are."""

from __future__ import annotations

import multiprocessing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pyrage import x25519

from checker import assess
from checker.evidence import EvidenceError, Store, load_config

DEFAULT_MINUTES = 15
# Tests analyse in their own process, so that their fakes and patches apply
# (tests/conftest.py); tests/test_analysis_limit.py runs the real child.
IN_PROCESS = False
# Once the result is in, the child has only to exit; past this it's killed.
_EXIT_SECONDS = 30
# An error's text, as the child sends it back: enough to say what went wrong.
_ERROR_TEXT = 2000


class AnalysisStopped(EvidenceError):
    """The analysis ran past its time and was stopped."""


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
    store: tuple[Path, str | None]
    host: str
    identity: str
    recipients: list[str]
    bundle_id: str | None
    prior: tuple[float, str]
    whitelist: Any
    packs: list | None
    pack_problems: list[str] | None
    verify: Any
    home: Path | None
    cached_only: bool
    run_left: float | None


def minutes_for(store: Store) -> int:
    """The limit, from the settings beside the store, as its database address is
    found (Store); the default when there are none to read."""
    path, _ = store.opened_with
    try:
        return load_config(path.parent).analysis.minutes_per_host
    except (EvidenceError, OSError, ValueError):
        return DEFAULT_MINUTES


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
) -> dict[str, Any]:
    """checker.assess.analyze, in a process of its own, stopped after `seconds`
    (by default the settings' analysis.minutes_per_host). Returns the stored
    assessment; raises AnalysisStopped past the limit, the EvidenceError the
    analysis raised, or AnalysisFailed for any other failure."""
    if IN_PROCESS:
        return assess.analyze(
            store, host, identity, recipients, bundle_id, prior, whitelist, packs, pack_problems,
            verifier=_verifier(verifying, verifying.run if verifying else None),
        )  # fmt: skip
    if seconds is None:
        minutes = minutes_for(store)
        seconds, limit = minutes * 60, f"{minutes} minute{'s' if minutes != 1 else ''}"
    else:
        limit = f"{seconds:g} seconds"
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
        run_left=run.left() if run is not None else None,
    )
    # Spawned, not forked: a fork would copy this process's open database
    # connections and threads (the web interface's) into the child.
    context = multiprocessing.get_context("spawn")
    receive, send = context.Pipe(duplex=False)
    child = context.Process(target=_child, args=(send, job), name="checker-analysis", daemon=True)
    child.start()
    send.close()
    message = None
    try:
        if not receive.poll(seconds):
            raise AnalysisStopped(
                f"the analysis was stopped after {limit} (analysis.minutes_per_host)."
                " A collection can be made to take this long; nothing else was looked at."
            )
        try:
            message = receive.recv()
        except EOFError:
            message = None
    finally:
        receive.close()
        child.join(_EXIT_SECONDS if message is not None else 0)
        if child.is_alive():
            child.kill()
            child.join()
    if message is None:
        raise AnalysisFailed(
            f"the analysis's process ended without a result (exit code {child.exitcode})"
        )
    kind, value, used = message
    if run is not None:
        run.used += used
    if kind == "done":
        return value
    if kind == "evidence":
        raise EvidenceError(value)
    raise AnalysisFailed(f"the analysis failed: {value}")


def _verifier(verifying: Verifying | None, run: Any) -> Any:
    if verifying is None:
        return None
    from checker.official import verifier_for

    return verifier_for(
        verifying.settings, verifying.home, cached_only=verifying.cached_only, run=run
    )


def _child(send: Any, job: _Job) -> None:
    """The analysis, in the process started for it: sends back ("done", the
    assessment, download seconds used), ("evidence", its text, ...) or
    ("failed", the error's type and text, ...)."""
    from checker.verify.fetch import RunClock

    run = RunClock(job.run_left) if job.run_left is not None else None
    try:
        path, url = job.store
        store = Store(path, url=url)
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
        message = ("done", result, run.used if run else 0.0)
    except EvidenceError as exc:
        message = ("evidence", str(exc)[:_ERROR_TEXT], run.used if run else 0.0)
    except Exception as exc:  # noqa: BLE001 - sent back, the parent decides
        text = f"{type(exc).__name__}: {exc}"[:_ERROR_TEXT]
        message = ("failed", text, run.used if run else 0.0)
    send.send(message)
    send.close()
