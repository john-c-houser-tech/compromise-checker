"""Run the fuzz harnesses in fuzz/ with atheris (docs/fuzzing.md).

    .venv-fuzz/bin/python scripts/fuzz.py                 every harness, 10 minutes each
    .venv-fuzz/bin/python scripts/fuzz.py stream --minutes 60
    .venv-fuzz/bin/python scripts/fuzz.py --seeds         rewrite the seed files in fuzz/corpus/
    python -I scripts/fuzz.py stream --replay FILE        run one saved input, without atheris

Laptop only (plan decision 2, John, 2026-12-05): an input that makes a parser
fail is a way to blind the checker, so it is written under --findings
(~/fuzz-findings/ by default), outside the repository, never printed in CI.
The inputs libFuzzer keeps along the way go there too; the committed corpus
in fuzz/corpus/ is only read.

atheris has wheels for Python 3.12 to 3.14, so it lives in its own
environment, made once:

    uv venv --python 3.14 .venv-fuzz
    uv pip install --python .venv-fuzz/bin/python --only-binary atheris -e '.[fuzz]'
"""

import argparse
import faulthandler
import importlib.util
import resource
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FUZZ = ROOT / "fuzz"
CORPUS = FUZZ / "corpus"
# Per input: past this a parser counts as stuck (plan, "What counts as a failure").
TIMEOUT_SECONDS = 5
RSS_LIMIT_MB = 2048


def harnesses() -> list[str]:
    return sorted(p.stem for p in FUZZ.glob("*.py") if not p.stem.startswith("_"))


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"fuzz_{name}", FUZZ / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_seeds() -> None:
    for name in harnesses():
        made = getattr(load(name), "seeds", None)
        if made is None:
            continue
        folder = CORPUS / name
        folder.mkdir(parents=True, exist_ok=True)
        for old in folder.glob("seed-*"):
            old.unlink()
        for seed, data in made().items():
            (folder / seed).write_bytes(data)
        print(f"{name}: {len(made())} seeds")


def fuzz_one(name: str, seconds: int, findings: Path) -> None:
    """Runs in its own process: atheris.Fuzz() never returns."""
    import atheris

    with atheris.instrument_imports(include=["checker"]):
        harness = load(name)
    work = findings / name
    kept = work / "corpus"
    kept.mkdir(parents=True, exist_ok=True)
    args = [
        sys.argv[0],
        str(kept),  # libFuzzer adds new inputs to the first folder only
        str(CORPUS / name),
        f"-max_total_time={seconds}",
        f"-timeout={TIMEOUT_SECONDS}",
        f"-rss_limit_mb={RSS_LIMIT_MB}",
        f"-max_len={getattr(harness, 'MAX_LEN', 4096)}",
        f"-artifact_prefix={work}/",
        "-print_final_stats=1",
    ]
    mutate = getattr(harness, "mutate", None)
    custom = None
    if mutate is not None:

        def custom(data: bytes, max_size: int, seed: int) -> bytes:
            return mutate(data, max_size, seed, atheris.Mutate)

    atheris.Setup(args, harness.one_input, custom_mutator=custom)
    atheris.Fuzz()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("names", nargs="*", help="harnesses (default: all)")
    parser.add_argument("--minutes", type=float, default=10)
    parser.add_argument("--findings", type=Path, default=Path.home() / "fuzz-findings")
    parser.add_argument("--seeds", action="store_true", help="rewrite fuzz/corpus/*/seed-*")
    parser.add_argument("--replay", type=Path, help="run this one input through the harness")
    parser.add_argument("--one", help=argparse.SUPPRESS)
    options = parser.parse_args()

    if options.seeds:
        write_seeds()
        return 0
    if options.replay:
        if len(options.names) != 1:
            parser.error("--replay needs one harness")
        replay(options.names[0], options.replay)
        print("no failure")
        return 0
    findings = options.findings.expanduser().resolve()
    if ROOT in findings.parents or findings == ROOT:
        parser.error("--findings must be outside the repository")
    if options.one:
        # At least a second: libFuzzer reads 0 as no limit.
        fuzz_one(options.one, max(1, round(options.minutes * 60)), findings)
        return 0
    try:
        import atheris  # noqa: F401
    except ImportError:
        print("atheris isn't installed in this Python. " + __doc__.split("\n\n", 4)[-1],
              file=sys.stderr)  # fmt: skip
        return 2

    names = options.names or harnesses()
    unknown = set(names) - set(harnesses())
    if unknown:
        parser.error(f"no such harness: {', '.join(sorted(unknown))}")
    failed = []
    for name in names:
        before = _artifacts(findings / name)
        print(f"--- {name}: {options.minutes:g} min", flush=True)
        run = subprocess.run(  # noqa: S603 (this same script)
            [
                sys.executable,
                __file__,
                "--one",
                name,
                "--minutes",
                str(options.minutes),
                "--findings",
                str(findings),
            ],
            check=False,
        )
        new = _artifacts(findings / name) - before
        if new:
            failed.append(name)
            print(f"{name}: {len(new)} failing input(s) in {findings / name}/", flush=True)
        elif run.returncode != 0:
            failed.append(name)
            print(f"{name}: didn't run (exit status {run.returncode})", flush=True)
    print("failures in: " + ", ".join(failed) if failed else "no failures", flush=True)
    return 1 if failed else 0


def replay(name: str, path: Path) -> None:
    """One input through its harness, within the fuzzer's own limits: a
    saved input may be one that ran too long or used too much memory."""
    data = path.read_bytes()
    harness = load(name)
    _, hard = resource.getrlimit(resource.RLIMIT_AS)
    limit = RSS_LIMIT_MB * 1024 * 1024
    if hard != resource.RLIM_INFINITY:
        limit = min(limit, hard)
    resource.setrlimit(resource.RLIMIT_AS, (limit, hard))

    # A watchdog thread, not a signal: it fires during C code (json's parser)
    # too, and the reader can't catch it. It prints where the input was and
    # ends the process.
    print(f"(stopped, with a traceback, if over {TIMEOUT_SECONDS} s)", file=sys.stderr)
    faulthandler.dump_traceback_later(TIMEOUT_SECONDS, exit=True)
    try:
        harness.one_input(data)
    finally:
        faulthandler.cancel_dump_traceback_later()


def _artifacts(folder: Path) -> set[Path]:
    kinds = ("crash-", "timeout-", "oom-", "leak-", "slow-unit-")
    return {p for p in folder.glob("*") if p.name.startswith(kinds)} if folder.exists() else set()


if __name__ == "__main__":
    sys.exit(main())
