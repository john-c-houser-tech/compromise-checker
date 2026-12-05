"""Every input in fuzz/corpus/ through its harness, on every CI run.

The corpus holds the seeds and every input that once made a parser fail
(docs/fuzzing.md), so a fixed failure can't come back unnoticed. No fuzzer is
needed: the harnesses' own functions run the inputs."""

import importlib.util
from pathlib import Path

import pytest

FUZZ = Path(__file__).resolve().parent.parent / "fuzz"
NAMES = sorted(p.stem for p in FUZZ.glob("*.py") if not p.stem.startswith("_"))


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"fuzz_{name}", FUZZ / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CASES = [
    pytest.param(name, path, id=f"{name}/{path.name}")
    for name in NAMES
    for path in sorted((FUZZ / "corpus" / name).glob("*"))
]


def test_every_harness_has_a_corpus():
    assert NAMES
    for name in NAMES:
        assert any((FUZZ / "corpus" / name).glob("seed-*")), f"{name} has no seeds"


@pytest.mark.parametrize(("name", "path"), CASES)
def test_corpus_input(name, path):
    load(name).one_input(path.read_bytes())


@pytest.mark.parametrize("name", NAMES)
def test_seeds_are_the_committed_ones(name):
    """The seed files are what the harness's seeds() makes
    (`scripts/fuzz.py --seeds` rewrites them)."""
    made = getattr(load(name), "seeds", None)
    if made is None:
        pytest.skip("no seeds() in this harness")
    committed = {p.name: p.read_bytes() for p in (FUZZ / "corpus" / name).glob("seed-*")}
    assert committed == made()


def test_stream_mutator_reaches_the_records():
    """A mutator that only broke the gzip would test nothing past it: most of
    its outputs must still unpack, and many must pass the protocol's order
    checks, so the changed records reach the summary."""
    harness = load("stream")
    seeds = sorted((FUZZ / "corpus" / "stream").glob("seed-*"))
    outputs = []
    for number in range(300):
        data = seeds[number % len(seeds)].read_bytes()
        out = harness.mutate(data, 1 << 20, number, lambda d, _size: d[::-1])
        harness.one_input(out)
        outputs.append(out)
    assert sum(harness._unpack(o) is not None for o in outputs) > 250
    assert len(set(outputs)) > 200
    whole = [harness._read([o]) for o in outputs]
    assert sum(status != "broken" for status, _ in whole) > 60
