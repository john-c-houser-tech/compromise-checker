"""Every input in fuzz/corpus/ through its harness, on every CI run.

The corpus holds the seeds and every input that once made a parser fail
(docs/fuzzing.md), so a fixed failure can't come back unnoticed. No fuzzer is
needed: the harnesses' own functions run the inputs."""

import asyncio
import copy
import hashlib
import importlib.util
import json
import signal
import zlib
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pyrage
import pytest
from pyrage import x25519

from checker.analysis import parse_bundle
from checker.bundle_reader import READER_FAILED, UNREADABLE
from checker.evidence import BundleWriter

FUZZ = Path(__file__).resolve().parent.parent / "fuzz"
NAMES = sorted(p.stem for p in FUZZ.glob("*.py") if not p.stem.startswith("_"))


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"fuzz_{name}", FUZZ / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _set_aside(name: str, path: Path) -> tuple:
    """The analysis's fixed-* inputs hold records the analysis sets aside, by
    design (GHSA-96cr-658g-hm2c): the tests' strictness about shapes is off
    for them. The harness sets record_shapes.STRICT itself, so what a guard
    catches still fails."""
    return (pytest.mark.lenient,) if name == "analysis" and path.name.startswith("fixed-") else ()


CASES = [
    pytest.param(name, path, id=f"{name}/{path.name}", marks=_set_aside(name, path))
    for name in NAMES
    for path in sorted((FUZZ / "corpus" / name).glob("*"))
]


def test_every_harness_has_a_corpus():
    assert NAMES
    for name in NAMES:
        assert any((FUZZ / "corpus" / name).glob("seed-*")), f"{name} has no seeds"


# Far above any input's honest time, far below a stall like GHSA-rxrq's.
# An alarm stops an input that runs longer, a regular expression's search
# included (it checks for signals as it goes), so one that would never end
# fails by name instead of hanging CI.
SECONDS_PER_INPUT = 5


class _TooSlow(BaseException):  # not caught by code under test that catches Exception
    pass


@contextmanager
def _time_limit(seconds: float) -> Iterator[None]:
    def stop(signum, frame):
        raise _TooSlow

    old = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


STREAM = sorted((FUZZ / "corpus" / "stream").glob("*"))


@pytest.mark.parametrize(("name", "path"), CASES)
def test_corpus_input(name, path):
    harness, data = load(name), path.read_bytes()
    try:
        with _time_limit(SECONDS_PER_INPUT):
            harness.one_input(data)
    except _TooSlow:
        pytest.fail(f"{name}/{path.name} still running after {SECONDS_PER_INPUT} s")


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


ANALYSIS = sorted((FUZZ / "corpus" / "analysis").glob("*"))


@pytest.mark.parametrize(
    "path", [pytest.param(p, id=p.name, marks=_set_aside("analysis", p)) for p in ANALYSIS]
)
def test_the_analysis_harness_reads_as_parse_bundle_does(path, tmp_path):
    """The harness walks the stream itself; analyses decrypt a stored bundle
    (parse_bundle). Both must give the same events and snapshot."""
    harness = load("analysis")
    data = path.read_bytes()
    identity = x25519.Identity.generate()
    bundle = tmp_path / "b.age"
    bundle.write_bytes(pyrage.encrypt(data, [identity.to_public()]))
    row = {
        "id": "b",
        "path": str(bundle),
        "session": pyrage.encrypt(json.dumps(harness.SESSION).encode(), [identity.to_public()]),
        "started_at": harness.CONTROLLER_START.isoformat(),
        "ciphertext_sha256": hashlib.sha256(bundle.read_bytes()).hexdigest(),
        "plaintext_sha256": hashlib.sha256(data).hexdigest(),  # what was decrypted
    }
    stored = parse_bundle(row, identity)
    events, snapshot, _ = harness.parsed([data])
    assert [e.as_dict() for e in stored.events] == [e.as_dict() for e in events]
    assert stored.snapshot.as_dict() == snapshot.as_dict()


@pytest.mark.lenient  # as the fuzzer runs: a mutation may be set aside for its shape
def test_analysis_mutations_reach_the_checks():
    """Mutated seeds must still parse into events and state the checks read,
    most of them whole, and none may fail (each runs the whole analysis)."""
    harness = load("analysis")
    seeds = [p.read_bytes() for p in ANALYSIS if p.name.startswith("seed-")]
    reached = whole = 0
    for number in range(120):
        data = harness.mutate(seeds[number % len(seeds)], 1 << 20, number, lambda d, _s: d[::-1])
        harness.one_input(data)
        events, snapshot, problem = harness.parsed([data])
        reached += bool(events) or len(snapshot.sections) > 10
        whole += problem is None
    assert reached > 80
    assert whole > 30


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


PACKS = sorted((FUZZ / "corpus" / "packs").glob("*"))


def _reads(harness, data: bytes) -> bool:
    """Whether the harness's reader for this input took it or refused it."""
    _, reader, allowed = harness.MODES[data[0] % len(harness.MODES)]
    try:
        reader(data[1], data[2:])
    except allowed:
        return False
    return True


def test_the_pack_seeds_read_or_are_refused_as_meant():
    """Each seed is read whole, but for those made to be refused: a key list
    signed by a key that isn't the root key, and a signature under a key id
    two trusted keys share. (The fixed manifest is refused, as it should be.)"""
    harness = load("packs")
    refused = {p.name for p in PACKS if not _reads(harness, p.read_bytes())}
    assert refused == {
        "fixed-manifest-deep-nesting",
        "seed-key-list-other-signer",
        "seed-signature-shared-key-id",
    }


def test_the_seed_packs_reach_their_detections():
    """A pack that reads is put in force over made-up collections. The seeds'
    packs must apply to them and their own rules find something there, or a
    changed pack's rules would be fuzzed against nothing: on a vulnerable
    Ubuntu host, the same host fixed two days into the window, and a Rocky
    Linux host (the rpm version comparison)."""
    harness = load("packs")
    found = {}
    for path in PACKS:
        if path.name.startswith("seed-pack-"):
            pack = harness.read_pack(path.read_bytes()[2:])
            for host, findings in harness.in_force(pack).items():
                found[path.name.removeprefix("seed-pack-"), host] = sorted(
                    (f["check"], f["title"]) for f in findings if f["check"].startswith("pack.")
                )
    own = [
        ("pack.detection", "A script in the web root"),
        ("pack.detection", "A script in the web root changed"),
        ("pack.detection", "A script was removed from the web root"),
        ("pack.detection", "An SSH key added since the baseline"),
        ("pack.detection", "No listener on a port"),
        ("pack.exposure", "An application is vulnerable to a threat a pack describes"),
    ]
    vulnerable = ("pack.exposure", "A package is vulnerable to a threat a pack describes")
    unmitigated = ("pack.exposure", "A threat pack's mitigation isn't in place")
    logins = ("pack.detection", "Password logins while the host was exposed")
    assert found == {
        ("application", "ubuntu"): own,
        ("application", "fixed"): own,
        ("application", "rocky"): own,
        ("packages", "ubuntu"): [
            logins,
            ("pack.detection", "Requests the attack makes"),
            vulnerable,
            unmitigated,
        ],
        ("packages", "fixed"): [
            unmitigated,
            ("pack.exposure", "The host was exposed to a threat while it was active"),
        ],
        ("packages", "rocky"): [logins, vulnerable, unmitigated],
    }


def test_pack_mutations_reach_the_readers():
    """A mutator whose every output failed the first check would test nothing
    past it. The stand-in for the fuzzer's own byte changes breaks its input,
    so what still reads here was changed by value and shape: for each kind of
    file a fair share must read and some be refused, and none may fail."""
    harness = load("packs")
    seeds = [p.read_bytes() for p in PACKS if p.name.startswith("seed-")]
    read, refused = Counter(), Counter()
    for number in range(1500):
        data = harness.mutate(
            seeds[number % len(seeds)], harness.MAX_LEN, number, lambda d, _size: d[:2] + b"\xff"
        )
        harness.one_input(data)
        name = harness.MODES[data[0] % len(harness.MODES)][0]
        (read if _reads(harness, data) else refused)[name] += 1
    for name, _, _ in harness.MODES:
        assert refused[name], name
        assert read[name] / (read[name] + refused[name]) > 0.04, (name, read[name], refused[name])


def test_the_pack_mutator_takes_any_input():
    """It must give bytes back, never raise: a number too large to divide, a
    YAML value that holds itself."""
    harness = load("packs")
    # Aliases to aliases: ten lines that write out as a thousand million items.
    laughs = "a0: &a0 [x, x, x, x, x, x, x, x]\n" + "".join(
        f"a{n}: &a{n} [{', '.join([f'*a{n - 1}'] * 8)}]\n" for n in range(1, 10)
    )
    many = b"a: [" + b"[x, y], " * 1500 + b"z]"
    bodies = (b"version: " + b"9" * 400, b"a: &x [*x]", b"", b"[", b"\xff", laughs.encode(),
              b"version: !!bool maybe", many)  # fmt: skip
    for body in bodies:
        for mode in range(len(harness.MODES)):
            for number in range(40):
                out = harness.mutate(
                    bytes([mode, 0]) + body, harness.MAX_LEN, number, lambda d, _s: d
                )
                assert len(out) <= harness.MAX_LEN


def test_the_pack_mutator_gives_the_same_change_each_time():
    """One input and one seed give one output, whatever was changed before:
    the values it puts in are copies, so a later change in place can't
    reach the harness's own lists."""
    harness = load("packs")
    seeds = [p.read_bytes() for p in PACKS if p.name.startswith("seed-")]

    def changed():
        return [
            harness.mutate(seed, harness.MAX_LEN, number, lambda d, _s: d)
            for number in range(150)
            for seed in seeds
        ]

    assert changed() == changed()


def test_the_pack_harness_leaves_the_root_keys_alone():
    """It trusts a made-up root key for one call only."""
    from checker.packs import trust

    kept = trust.ROOT_KEYS
    harness = load("packs")
    for path in PACKS:
        harness.one_input(path.read_bytes())
    assert trust.ROOT_KEYS == kept
    assert harness.ROOT.line not in kept


VERIFY = sorted((FUZZ / "corpus" / "verify").glob("*"))


def test_the_verify_seeds_read_or_are_refused_as_meant():
    """Each seed is read whole, but for those made to be refused: a package
    with another epoch than the one asked for, a compression the tool doesn't
    read, and the vault's listing, whose lookup ends with the package found
    nowhere."""
    harness = load("verify")
    refused = {p.name for p in VERIFY if not _reads(harness, p.read_bytes())}
    assert {name for name in refused if name.startswith("seed-")} == {
        "seed-rpm-other-epoch",
        "seed-unpack-unsupported",
        "seed-vault",
    }


def test_the_verify_seeds_reach_what_they_are_for():
    """The lookups the seeds run must get as far as they are meant to: both
    headers in two downloads, the files of the folder asked for, the vault's
    minor releases in order, a dated copy from Launchpad's answer."""
    from checker.verify import deb, gpg, rpm

    harness = load("verify")
    seeds = harness.seeds()

    class Asked(harness._Site):
        def __init__(self, *args):
            super().__init__(*args)
            self.asked = []

        def get(self, url, limit, first=None):
            self.asked.append((url, first))
            return super().get(url, limit, first)

    kept = gpg.verify_detached
    gpg.verify_detached = harness._good_signature
    try:
        site = Asked(seeds["seed-rpm-files-in-two-downloads"][2:], 256)
        files, _, signer = rpm.Rpm(site, vaults=False).files(*harness.PACKAGE)
        assert signer == harness.SIGNER
        assert [first for url, first in site.asked if "/BaseOS/" in url][0] == rpm.FIRST_FETCH
        assert len([1 for url, _ in site.asked if "/BaseOS/" in url]) == 2
        assert files["/var/log/tallylog"] == {"ghost": True}
        assert files["/etc/pam.d/password-auth"] == {"link": "system-auth"}
        for name in ("seed-rpm-contents-zstd", "seed-rpm-contents-xz", "seed-rpm-contents-gzip"):
            site = Asked(seeds[name][2:], harness.MAX_LEN)
            found, _, _ = rpm.Rpm(site, vaults=False).contents(*harness.PACKAGE, harness.PREFIX)
            assert set(found) == {"/etc/pam.d/system-auth", "/etc/security/limits.conf"}, name
    finally:
        gpg.verify_detached = kept
    site = Asked(None, 0, seeds["seed-vault"][2:])
    with pytest.raises(rpm.PackageError):
        rpm.Rpm(site).files(*harness.PACKAGE)
    packages = [url for url, _ in site.asked if "/vault/rocky/" in url and "/os/" in url]
    minors = [url.split("/vault/rocky/")[1].split("/")[0] for url in packages]
    assert minors[::2] == ["9.4", "9.10", "9.3", "9.0"]  # the one the release names first
    lookup = deb.Ubuntu(harness._Answer(seeds["seed-launchpad"][2:]), now=harness.NOW)
    assert lookup._copies("noble", "pam", "1.5.3-5ubuntu5.1", "amd64") == [
        (f"{deb.SNAPSHOT}/20261101T082900Z", ["noble-updates"]),
        (f"{deb.SNAPSHOT}/20270102T115900Z", ["noble-security"]),
    ]
    files = deb.deb_files(seeds["seed-deb-xz"][2:])
    assert files["/etc/pam.d/" + "n" * 120]["mode"] == "0644"  # named by its pax header
    assert "/etc/pam.d/" + "g" * 120 in files  # and by its GNU long-name header
    assert files["/etc/pam.d/hard"] == files["/etc/pam.d/common-auth"]


def test_the_harness_s_own_packers_write_what_the_real_ones_read():
    """The seeds' compressed parts are written by hand, so they are the same
    bytes whatever the compression libraries' versions."""
    import lzma

    harness = load("verify")
    for data in (b"", b"x", b"made up\n" * 20_000):
        assert zlib.decompress(harness._gzip(data), wbits=31) == data
        assert lzma.decompress(harness._xz(data), format=lzma.FORMAT_XZ) == data
        assert harness.zstd.decompress(harness._zstd(data)) == data


def test_verify_mutations_reach_the_readers():
    """For each kind of file, some changed inputs must still read and some be
    refused, and none may fail. (Launchpad's answer is never refused, only
    passed over; the vault's lookup always ends with the package not found.)"""
    harness = load("verify")
    seeds = [p.read_bytes() for p in VERIFY if p.name.startswith("seed-")]
    read, refused = set(), set()
    for number in range(2000):
        data = harness.mutate(
            seeds[number % len(seeds)], harness.MAX_LEN, number, lambda d, _size: d + b" "
        )
        harness.one_input(data)
        name = harness.MODES[data[0] % len(harness.MODES)][0]
        (read if _reads(harness, data) else refused).add(name)
    names = {name for name, _, _ in harness.MODES}
    assert read == names - {"vault"}
    assert refused == names - {"launchpad"}


def test_the_verify_mutator_writes_no_more_than_a_few_values():
    """The fuzzer changes what it changed before. Once one change has set a
    tag's count to four thousand million, the next must not write as many
    values: that filled the fuzzer's memory."""
    import random

    from checker.verify import rpm

    harness = load("verify")
    _, main = rpm.split_package(harness.seeds()["seed-rpm-files"][2:])
    entries = harness._entries(main)
    for entry in entries:
        entry[3] = 2**32 - 1
    header = rpm.Header(harness._written(entries, main.store), 0)
    for number in range(200):
        rng = random.Random(number)  # noqa: S311 - repeatable choices, nothing secret
        changed = harness._change_header(header, rng, lambda d, _size: d)
        assert len(changed) < 1024 * 1024


def test_the_verify_mutator_asks_the_fuzzer_for_no_more_than_an_input_holds():
    """The fuzzer's own byte mutator makes a buffer of the size it is asked
    for. A cpio entry that said it held 1.7 GiB had the mutator ask for
    that: the fuzzer stopped on memory once in half a million inputs."""
    import random

    harness = load("verify")
    asked = []

    def bytes_changed(piece: bytes, size: int) -> bytes:
        asked.append(size)
        return piece

    archive = bytearray(harness._cpio([("./etc/x", 0o100644, b"hello")]))
    archive[54:62] = b"6F000000"
    for number in range(300):
        rng = random.Random(number)  # noqa: S311 - repeatable choices, nothing secret
        harness._change_cpio(bytes(archive), rng, bytes_changed)
    assert max(asked) <= len(archive) + 64
    asked.clear()
    for path in VERIFY:
        data = path.read_bytes()
        for number in range(60):
            data = harness.mutate(data, harness.MAX_LEN, number, bytes_changed) or data
    assert asked and max(asked) <= harness.MAX_LEN


def test_the_verify_mutator_ends_on_a_tar_size_with_a_minus_sign():
    """Octal digits may carry a sign: an entry of -512 bytes or fewer had the
    mutator's reading of a tar go round without end (found by review)."""
    harness = load("verify")
    header = bytearray(512)
    header[:5] = b"./etc"
    header[124:136] = b"-0000001000\0"
    assert len(harness._tar_headers(bytes(header) * 3)) == 3


def test_the_verify_harness_leaves_the_tool_as_it_found_it():
    """It answers for gpgv, and lowers what a package may unpack to, during
    one call only."""
    from checker.verify import deb, gpg, rpm

    kept = gpg.verify_detached, deb.MAX_DATA, rpm.MAX_PAYLOAD
    harness = load("verify")
    for path in VERIFY:
        harness.one_input(path.read_bytes())
    assert (gpg.verify_detached, deb.MAX_DATA, rpm.MAX_PAYLOAD) == kept
    assert deb.MAX_DATA == 512 * 1024 * 1024 and rpm.MAX_PAYLOAD == 128 * 1024 * 1024


ADVISOR = sorted((FUZZ / "corpus" / "advisor").glob("*"))


def test_the_advisor_seeds_reach_what_they_are_for():
    """A seed that the judge set aside for the wrong reason would leave the
    rest of the judging unfuzzed: each proposal seed is accepted or set aside
    as meant, a coverage suggestion likewise, and the steering seed is seen
    to address an AI where the clean one isn't."""
    import json

    from checker.advisor import coverage, proposals

    harness = load("advisor")
    seeds = harness.seeds()

    def judged(name: str) -> list:
        data = seeds[name]
        return [
            (j.accepted, j.reason.split(":")[0][:44])
            for j in harness.judge(json.loads(data[2:])["proposals"], data[1])
        ]

    assert judged("seed-whitelist-accepted") == [
        (True, ""),
        (True, ""),
        (False, "it is for the group, and the host is in none"),
    ]
    assert judged("seed-whitelist-group") == [(True, ""), (True, "")]
    assert judged("seed-whitelist-critical-finding") == [
        (False, "package.changed can raise critical findings"),
        (False, "process.hidden can raise critical findings"),
        (False, "web.worker_child can raise critical findings"),
    ]
    assert judged("seed-whitelist-host-with-a-chain") == [
        (False, "the host is assessed with a chain"),
    ]
    assert judged("seed-whitelist-steered") == [
        (False, "text in the case (from_host) addresses an AI"),
    ]
    suggestions = json.loads(seeds["seed-coverage"][2:])["suggestions"]
    ids = {f"F-{n + 1}" for n in range(len(harness._case()[0]))}
    found = coverage.judge(suggestions, harness.GAPS, ids, harness.CONFIG)
    assert [j.accepted for j in found] == [True, True, False]
    assert proposals.steering(json.loads(seeds["seed-steering"][2:])) == "F-2"
    assert proposals.steering(json.loads(seeds["seed-steering-clean"][2:])) is None


def test_the_advisor_seeds_are_taken_or_refused_as_meant():
    """Each seed gets past its first reading but for those made not to: an
    explanation whose verdict contradicts the band, a layer of broken rules.
    Every fixed layer is refused; the fixed case is read."""
    harness = load("advisor")
    refused = {p.name for p in ADVISOR if not harness.taken(p.read_bytes())}
    assert refused == {
        "fixed-layer-an-alias-repeating-its-errors",
        "fixed-layer-hundreds-of-errors",
        "fixed-layer-int-of-nothing",
        "fixed-layer-list-as-a-key",
        "fixed-layer-nested-too-deeply",
        "fixed-layer-timestamp-not-a-time",
        "fixed-layer-value-not-fitting-its-tag",
        "seed-explain-contradicts-band",
        "seed-layer-refused",
    }


def test_the_seed_layer_hides_what_its_rules_name():
    """The layer seed's rules match the made-up findings, so a changed layer
    is applied to something."""
    import copy

    from checker import whitelist

    harness = load("advisor")
    findings, events = harness._case()
    path = harness._home() / "seed.yaml"
    path.write_bytes(harness.seeds()["seed-layer"][2:])
    try:
        merged = whitelist.build([("host", "seed.yaml", whitelist.read_layer(path))])
    finally:
        path.unlink()
    marked = copy.deepcopy(findings)
    merged.apply(marked, harness.TODAY, events)
    hidden = {f["suppressed_by"]["rule"] for f in marked if f.get("suppressed_by")}
    assert hidden == {"site-pam-sshd", "site-injected", "site-container"}


def test_advisor_mutations_reach_the_readers():
    """For each kind of input, a fair share of changed inputs must get past
    the first reading and some be refused, and none may fail. The stand-in
    for the fuzzer's own byte changes breaks its input, so what is still
    taken was changed by value and shape."""
    harness = load("advisor")
    seeds = [p.read_bytes() for p in ADVISOR if p.name.startswith("seed-")]
    took, refused = Counter(), Counter()
    for number in range(3000):
        data = harness.mutate(
            seeds[number % len(seeds)], harness.MAX_LEN, number, lambda d, _size: d[:2] + b"\xff{"
        )
        harness.one_input(data)
        name = harness.MODES[data[0] % len(harness.MODES)][0]
        (took if harness.taken(data) else refused)[name] += 1
    for name, _ in harness.MODES:
        assert refused[name], name
        assert took[name] / (took[name] + refused[name]) > 0.04, (name, took[name], refused[name])
    # And each seed is changed by value and shape: the mutator once read no
    # tree that held a number, which is every proposal and every layer.
    for path in ADVISOR:
        seed = path.read_bytes()
        if not path.name.startswith("seed-") or seed[0] % len(harness.MODES) == 6:
            continue
        changed = 0
        for number in range(60):
            data = harness.mutate(seed, harness.MAX_LEN, number, lambda d, _size: None)
            changed += data is not None and data[:2] == seed[:2] and data[2:] != seed[2:]
        assert changed >= 20, (path.name, changed)


def test_the_advisor_mutator_takes_any_input_and_gives_the_same_change_each_time():
    harness = load("advisor")
    laughs = "a0: &a0 [x, x, x, x, x, x, x, x]\n" + "".join(
        f"a{n}: &a{n} [{', '.join([f'*a{n - 1}'] * 8)}]\n" for n in range(1, 10)
    )
    bodies = (b"", b"[", b"\xff", b"a: &x [*x]", b"rules: !!bool maybe", laughs.encode(),
              b'{"a": ' * 3000, b"a: [" + b"[x, y], " * 1500 + b"z]")  # fmt: skip
    for body in bodies:
        for mode in range(len(harness.MODES)):
            for number in range(25):
                out = harness.mutate(
                    bytes([mode, 0]) + body, harness.MAX_LEN, number, lambda d, _s: d
                )
                assert len(out) <= max(harness.MAX_LEN, len(body) + 2)
    seeds = [p.read_bytes() for p in ADVISOR if p.name.startswith("seed-")]

    def changed():
        return [
            harness.mutate(seed, harness.MAX_LEN, number, lambda d, _s: d)
            for number in range(100)
            for seed in seeds
        ]

    assert changed() == changed()


def test_the_advisor_harness_leaves_no_files_behind():
    """Layers and proposal files are written to a folder of the harness's
    own, and each is removed in the same call."""
    harness = load("advisor")
    for path in ADVISOR:
        harness.one_input(path.read_bytes())
        harness.taken(path.read_bytes())
    assert list(harness._home().iterdir()) == []


# Why each fixed-* collection is now set aside or refused (GHSA-96cr-658g-hm2c).
FIXED_COLLECTIONS = {
    "fixed-log-time-not-text": (
        "set aside",
        "auth_log: /var/log/auth.log: its facts not as the collector sends them (mtime)",
    ),
    "fixed-number-for-text": (
        "set aside",
        "accounts: account record not as the collector sends it (name)",
    ),
    "fixed-start-time-no-zone": ("refused", "line 1: ?.started_at: timezone_aware"),
    "fixed-text-for-a-mapping": (
        "set aside",
        "accounts: account record not as the collector sends it (password)",
    ),
}


def test_every_fixed_collection_has_its_reason():
    assert {p.name for p in ANALYSIS if p.name.startswith("fixed-")} == set(FIXED_COLLECTIONS)


@pytest.mark.lenient
@pytest.mark.parametrize("name", sorted(FIXED_COLLECTIONS))
def test_fixed_collections_are_set_aside_or_refused(name):
    """Each once stopped an analysis or failed checks; now what isn't as the
    collector sends it is set aside, or the stream is refused, for its reason.
    (Each also stops later on a protocol error, so the reason is matched.)"""
    harness = load("analysis")
    data = (FUZZ / "corpus" / "analysis" / name).read_bytes()
    _, snapshot, problem = harness.parsed(harness._pieces(data))
    how, why = FIXED_COLLECTIONS[name]
    if how == "refused":
        assert problem == why
    else:
        assert why in (snapshot.live.get("set_aside") or [])


def test_the_advisor_harness_notices_a_judge_that_forgets_a_promise(monkeypatch):
    """The harness's checks of an accepted rule are written apart from the
    judge's, so a judge that drops one fails the run. (Its first review broke
    the judge eighteen ways, and the harness of the time noticed four.)"""
    from checker import whitelist
    from checker.advisor import proposals

    harness = load("advisor")
    seeds = harness.seeds()
    honest = json.loads(seeds["seed-whitelist-group"][2:])
    harness._proposals(honest, 1 | 16, "Elevated")  # as it is: nothing to notice

    def run(change, choice: int = 1 | 16) -> None:
        raw = copy.deepcopy(honest)
        change(raw["proposals"])
        harness._proposals(raw, choice, harness.BANDS[(choice & 7) % len(harness.BANDS)])

    def a_year(listed):
        listed[0]["expires_in_days"] = 400

    def by_hand(listed):
        listed[0] = harness._proposal(8)

    def wide(listed):
        listed[0]["match"]["path"] = "/etc/pam.d/sshd*"

    def unnamed(listed):
        del listed[0]["match"]["path"]

    def same_id(listed):
        listed[1]["id"] = listed[0]["id"]

    for change in (a_year, by_hand, wide, unnamed, same_id):
        run(change)  # the honest judge refuses each: nothing is accepted
    with monkeypatch.context() as patch:
        patch.setattr(proposals, "MAX_DAYS", 9999)
        with pytest.raises(AssertionError, match="within 90 days"):
            run(a_year)
    with monkeypatch.context() as patch:
        patch.setattr(proposals, "HAND_ONLY", frozenset())
        with pytest.raises(AssertionError, match="only by hand"):
            run(by_hand)
    with monkeypatch.context() as patch:
        patch.setattr(proposals, "_exactness", lambda rule, named: None)
        patch.setattr(proposals, "_pool_problem", lambda *args: None)
        with pytest.raises(AssertionError, match="wider than its findings need"):
            run(wide)
    with monkeypatch.context() as patch:
        patch.setattr(proposals, "_exactness", lambda rule, named: None)
        patch.setattr(proposals, "_pool_problem", lambda *args: None)
        patch.setattr(whitelist, "path_matches", lambda pattern, path: True)
        with pytest.raises(AssertionError):
            run(wide)
    with monkeypatch.context() as patch:
        patch.setattr(proposals, "judge", _judge_that_keeps_no_ids(proposals.judge))
        with pytest.raises(AssertionError, match="id already used"):
            run(same_id)
    with monkeypatch.context() as patch:
        patch.setattr(proposals, "judge", _judge_blind_to(proposals.judge, "band"))
        with pytest.raises(AssertionError, match="needs a person first"):
            run(lambda listed: None, choice=2 | 16)
    with monkeypatch.context() as patch:
        patch.setattr(proposals, "judge", _judge_blind_to(proposals.judge, "steered"))
        with pytest.raises(AssertionError, match="needs a person first"):
            run(lambda listed: None, choice=1 | 16 | 64)


def _judge_blind_to(judge, name: str):
    def blind(*args, **kwargs):
        kwargs[name] = None
        return judge(*args, **kwargs)

    return blind


def _judge_that_keeps_no_ids(judge):
    def forgetful(listed, *args, **kwargs):
        return [judged for one in listed for judged in judge([one], *args, **kwargs)]

    return forgetful
