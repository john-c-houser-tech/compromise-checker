"""Calibration (plan 2.10): run the read-only proof on all nine systems, the
detection proof on Ubuntu 24.04, Rocky 9, Arch and Omarchy, and the deploy-day
proof on Ubuntu 24.04 and Rocky 9, gather each run's assessment, and write the
results tables into docs/scoring.md. That's 15 servers, at most nine at a time,
and another for each proof that broke off and was tried again.

Asserts done-means 2 and 3: every clean image scores Low (with the proof's
whitelist and the base profile), and every detection behaviour and chain
reaches its band. And the deploy day (DD.5): each deploy passes its proof,
read without notice, with the operator's notice, and after a new baseline.
Costs Linode time: run only with John's approval.

    python tests/integration/calibrate.py [--write-docs]
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import signal
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import readonly_proof as proof  # noqa: E402  (the token, as the proofs read it)

SCORING = HERE.parents[1] / "docs" / "scoring.md"
COMPROMISED = ("ubuntu24.04", "rocky9", "arch", "omarchy")  # for the detection proof
START, END = "<!-- calibration:start -->", "<!-- calibration:end -->"


PROVING: list[subprocess.Popen] = []  # the proofs started, for `stop`
BROKE_OFF: list[str] = []  # said again at the end: the reason may be the tool's, not the network's


def run(script: str, out: Path, *extra: str) -> tuple[list[dict], int]:
    """One proof, its results as JSON (it prints its own report too), and
    its exit status. The token is read once, by the caller, and passed on.
    Its lines start with its name, since two run at once."""
    with subprocess.Popen(  # noqa: S603
        [sys.executable, "-u", str(HERE / script), "--json", str(out), *extra],
        cwd=HERE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    ) as proving:
        PROVING.append(proving)
        for line in proving.stdout:
            line = f"{script.removesuffix('_proof.py')}: {line.rstrip()}"
            say(line)
            if any(said in line for said in proof.SAY_AGAIN):
                BROKE_OFF.append(line)
    return (json.loads(out.read_text()) if out.exists() else []), proving.returncode


def say(line: str) -> None:
    """A closed terminal mustn't stop the reading: a proof that can't print can't clean up."""
    with contextlib.suppress(OSError):
        print(line, flush=True)


def stop(number: int, _frame: object) -> None:
    """Killed, or its terminal closed: have the proofs delete their servers, and wait for them."""
    for proving in PROVING:
        proving.terminate()  # does nothing to one that's done
    raise SystemExit(128 + number)


def proved(*proofs: tuple) -> list[tuple[list[dict], int]]:
    """These proofs side by side. In threads, so that Ctrl-C, which reaches the proofs too, waits
    here while they delete their servers: `subprocess` kills a child it was waiting for itself."""
    with ThreadPoolExecutor(len(proofs)) as pool:
        return [done.result() for done in [pool.submit(run, *proof) for proof in proofs]]


def _score(outcome: dict | None) -> str:
    outcome = outcome or {}
    probability = outcome.get("probability")
    shown = f"{probability:.1%}" if isinstance(probability, (int, float)) else "?"
    return f"{outcome.get('band') or '?'} ({shown})"


SEVERITY = ("critical", "high", "medium", "low", "info")


def _bands(counts: dict | None) -> str:
    """The findings left, by band, most severe first."""
    order = {band: i for i, band in enumerate(SEVERITY)}
    ranked = sorted((counts or {}).items(), key=lambda kv: (order.get(kv[0], len(order)), kv[0]))
    return ", ".join(f"{n} {b}" for b, n in ranked) or "none"


def deploy_table(deploy: list[dict], golden: bool = False) -> tuple[list[str], list[str]]:
    """The deploy day's rows (plan DD.5): its three scores and, for each, the compromise
    findings left by band; and what fails its proof."""
    problems = []
    lines = [
        "",
        "| Deploy image | Without notice | With notice | After a new baseline | Rules used |",
        "|---|---|---|---|---|",
    ]
    for r in sorted(deploy, key=lambda r: r["distro"]):
        outcomes = [r.get(k) for k in ("without_notice", "with_notice", "after_baseline")]
        cells = [
            f"{_score(o)}; left: {_bands((o or {}).get('findings_by_band'))}" for o in outcomes
        ]
        noticed = r.get("with_notice")
        used = len(noticed.get("rules_used") or []) if noticed else "?"
        lines.append(f"| {r['distro']} | {' | '.join(cells)} | {used} |")
        if r.get("inconclusive"):
            problems.append(f"{r['distro']} (deploy): inconclusive, {r['inconclusive']}")
        elif r.get("error"):
            problems.append(f"{r['distro']} (deploy): {r['error']}")
        elif not r.get("passed"):
            problems.append(f"{r['distro']}: the deploy-day proof failed")
        if golden and r.get("golden_error"):  # the deploy proof itself passes without its case
            problems.append(f"{r['distro']} (deploy): its golden case: {r['golden_error']}")
        names = ("without notice", "with notice", "after a new baseline")
        for name, o in zip(names, outcomes, strict=True):
            for problem in (o or {}).get("problems") or []:
                problems.append(f"{r['distro']} (deploy, {name}): {problem}")
    return lines, problems


def unchecked(official: dict) -> str:
    """Why a clean server's score isn't what `checker analyze` would give: it also compares login
    files with the distribution's signed packages, and what couldn't be compared counts for more."""
    if not (official.get("unchanged") or official.get("counts")):
        return "no login file was compared with the signed packages"
    left = {**(official.get("not_checked") or {}), **(official.get("unchanged_not_checked") or {})}
    # These also cover the PAM folder's own files, whose reasons aren't counted by themselves.
    for why, words in (
        ("offline", "servers out of reach"),
        ("starved", "no time left"),
        ("transient", "failed, may work again"),
    ):
        if official.get(why):
            left[words] = official[why]
    if not left:
        return ""
    return "login files not compared with the signed packages: " + "; ".join(
        f"{count} ({reason})" for reason, count in left.items()
    )


def table(
    clean: list[dict], detection: list[dict], deploy: list[dict] | None = None, golden: bool = False
) -> tuple[str, list[str]]:
    """The results as Markdown, and what breaks done-means 2 or 3 or the deploy day."""
    problems = []
    lines = [
        f"Calibration run of {date.today().isoformat()} (tests/integration/calibrate.py).",
        "",
        "| Clean image | Probability | Band | Compromise findings by band |",
        "|---|---|---|---|",
    ]
    for r in sorted(clean, key=lambda r: r["distro"]):
        bands = ", ".join(f"{n} {b}" for b, n in sorted(r.get("findings_by_band", {}).items()))
        probability = r.get("probability")
        shown = f"{probability:.1%}" if isinstance(probability, (int, float)) else "?"
        lines.append(f"| {r['distro']} | {shown} | {r.get('band') or '?'} | {bands or 'none'} |")
        if r.get("band") != "Low":
            problems.append(f"{r['distro']} (clean) scored {r.get('band')} ({shown})")
        if not r.get("passed"):
            problems.append(f"{r['distro']}: the read-only proof failed")
        if unread := unchecked(r.get("official") or {}):
            problems.append(f"{r['distro']}: {unread}")
    lines += [
        "",
        "| Compromised image | Probability | Band | Behaviours and chains |",
        "|---|---|---|---|",
    ]
    for r in sorted(detection, key=lambda r: r["distro"]):
        probability = r.get("probability")
        shown = f"{probability:.1%}" if isinstance(probability, (int, float)) else "?"
        found, missed = len(r.get("found") or []), len(r.get("missing") or [])
        lines.append(
            f"| {r['distro']} | {shown} | {r.get('band') or '?'} | {found} found, {missed} missed |"
        )
        problems += [f"{r['distro']}: {m}" for m in r.get("missing") or []]
        if r.get("error"):
            problems.append(f"{r['distro']}: {r['error']}")
        if r.get("band") not in ("High", "Critical"):
            problems.append(f"{r['distro']} (compromised) scored {r.get('band')} ({shown})")
    if deploy is not None:
        rows, more = deploy_table(deploy, golden)
        lines += rows
        problems += more
    return "\n".join(lines), problems


def write_docs(text: str) -> None:
    doc = SCORING.read_text(encoding="utf-8")
    if START in doc and END in doc:
        head, rest = doc.split(START, 1)
        doc = head + START + "\n" + text + "\n" + END + rest.split(END, 1)[1]
    else:
        doc = doc.rstrip("\n") + f"\n\n## Calibration\n\n{START}\n{text}\n{END}\n"
    SCORING.write_text(doc, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--write-docs", action="store_true", help="update docs/scoring.md")
    parser.add_argument("--golden", help="also re-export the golden cases into this directory")
    args = parser.parse_args()
    if args.golden:
        args.golden = str(Path(args.golden).resolve())  # the proofs run in tests/integration
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    if not os.environ.get("LINODE_TOKEN"):
        os.environ["LINODE_TOKEN"] = proof.linode_token()  # one 1Password prompt
    with tempfile.TemporaryDirectory(prefix="cc-calibrate-") as work:
        work = Path(work)
        exported = ("--golden", args.golden) if args.golden else ()
        [(clean, clean_status)] = proved(
            ("readonly_proof.py", work / "clean.json", "--distro", "all")
        )
        # Six servers together, fewer than the first proof's.
        (detection, detection_status), (deploy, deploy_status) = proved(
            (
                *("detection_proof.py", work / "detection.json"),
                *("--distro", *COMPROMISED, *exported),
            ),
            ("deploy_day_proof.py", work / "deploy.json", *exported),
        )
    text, problems = table(clean, detection, deploy, golden=bool(args.golden))
    for name, results, status in (
        ("read-only proof", clean, clean_status),
        ("detection proof", detection, detection_status),
        ("deploy-day proof", deploy, deploy_status),
    ):
        if not results:
            problems.append(f"the {name} wrote no results (exit status {status})")
    print("\n" + text)
    if args.write_docs:
        # Written either way, so a failing run is on record too; its
        # failures and second tries are listed with it.
        notes = [f"NOTE: {line}" for line in BROKE_OFF] + [f"FAIL: {p}" for p in problems]
        write_docs(text + "".join(f"\n\n{note}" for note in notes))
    for line in BROKE_OFF:
        print(f"NOTE: {line}")
    for problem in problems:
        print(f"FAIL: {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
