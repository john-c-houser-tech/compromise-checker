"""Every input in fuzz/corpus/ through its harness, on every CI run.

The corpus holds the seeds and every input that once made a parser fail
(docs/fuzzing.md), so a fixed failure can't come back unnoticed. No fuzzer is
needed: the harnesses' own functions run the inputs."""

import asyncio
import importlib.util
import time
import zlib
from pathlib import Path

import pytest
from pyrage import x25519

from checker.bundle_reader import READER_FAILED, UNREADABLE
from checker.evidence import BundleWriter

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


# Far above any input's honest time, far below a stall like GHSA-rxrq's.
# Checked once the input finishes: a slow input fails; one that never ends
# would hang until CI's own job time limit.
SECONDS_PER_INPUT = 5

STREAM = sorted((FUZZ / "corpus" / "stream").glob("*"))


@pytest.mark.parametrize(("name", "path"), CASES)
def test_corpus_input(name, path):
    started = time.monotonic()
    load(name).one_input(path.read_bytes())
    assert time.monotonic() - started < SECONDS_PER_INPUT


@pytest.mark.parametrize("path", [p for p in STREAM if p.name.startswith("fixed-")], ids=str)
def test_fixed_streams_are_refused_for_a_reason(path):
    """Each once got through, or got stuck; now each is refused, as broken,
    with the reason, rather than read or lost to an unexpected error."""
    status, problem = load("stream").outcome(path.read_bytes())
    assert status == "broken"
    assert problem and not problem.startswith(UNREADABLE)


def test_the_seeds_give_every_status():
    statuses = {p.name: load("stream").outcome(p.read_bytes())[0] for p in STREAM}
    assert {k: v for k, v in statuses.items() if k.startswith("seed-")} == {
        "seed-cut-off": "incomplete",
        "seed-every-record": "partial",
        "seed-minimal": "complete",
        "seed-refused": "refused",
    }


@pytest.mark.parametrize("path", STREAM, ids=lambda p: p.name)
def test_the_reader_process_reads_the_corpus_as_the_harness_does(path, tmp_path):
    """The harness reads in this process; collections are read in a process
    of their own (BundleWriter). Both must come to the same status."""
    data = path.read_bytes()
    recipients = [str(x25519.Identity.generate().to_public())]
    writer = BundleWriter(tmp_path / "b.age", recipients)

    async def feed():
        for start in range(0, len(data), 4096):
            await writer.write(data[start : start + 4096])

    asyncio.run(feed())
    sealed = writer.seal()
    assert sealed.status == load("stream").outcome(data)[0]
    assert not (sealed.problem or "").startswith(READER_FAILED)


@pytest.mark.parametrize("name", NAMES)
def test_seeds_are_the_committed_ones(name):
    """The seed files are what the harness's seeds() makes
    (`scripts/fuzz.py --seeds` rewrites them)."""
    made = getattr(load(name), "seeds", None)
    if made is None:
        pytest.skip("no seeds() in this harness")
    committed = {p.name: p.read_bytes() for p in (FUZZ / "corpus" / name).glob("seed-*")}
    # Compared unpacked where they are gzip: compressors (zlib, zlib-ng) may
    # pack the same content differently.
    assert {k: _unpacked(v) for k, v in committed.items()} == {
        k: _unpacked(v) for k, v in made().items()
    }


def _unpacked(data: bytes) -> bytes:
    if not data.startswith(b"\x1f\x8b"):
        return data
    return zlib.decompressobj(wbits=31).decompress(data)  # as far as it goes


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
    assert sum(status != "broken" for status, _, _ in whole) > 60
