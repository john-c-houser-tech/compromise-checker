"""Fuzz harness: threat packs, the pack index, the key list, release
manifests, and the minisign signatures over them.

What reaches the tool from a packs source or a release's download is checked
against a signature before any of it is read, so only the signature's own
parsing reads bytes from whoever serves the address or sits on the network
path. The files themselves are read after that: a holder of a signing key
(NouriLoop's, or an organization's own for its packs) wrote them. A failure
there is an ordinary bug, but one that would reach every site that pulls.

The first byte picks what is read, the second a choice the reader's part
makes (which keys are trusted, which key signs); the rest is the file. Where
the tool checks a signature before it reads, the harness signs the input
itself with a made-up key, trusted only for that call. A reader may raise only
its own error (PackError, PullError, TrustError, ReleaseError,
SignatureError); anything else is a failure. A pack that reads is then put in
force over a made-up collection, with every check run, as the analysis does.

See docs/fuzzing.md and plans/fuzzing-scorecard-plan-2026-12-05.md.
"""

import base64
import copy
import hashlib
import importlib.util
import json
import random
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from checker import releases
from checker.checks import load_checks
from checker.packs import trust
from checker.packs.detect import reference_problems
from checker.packs.format import PackError
from checker.packs.format import read as read_pack
from checker.packs.pull import PullError, pack_path, read_index
from checker.packs.signing import SignatureError, public_key, verify

MAX_LEN = 64 * 1024  # the readers take 256 KiB; inputs that long make few runs a second
NOW = datetime(2027, 1, 2, 12, 0, tzinfo=UTC)


def _sibling(name: str):
    spec = importlib.util.spec_from_file_location(
        f"fuzz_{name}", Path(__file__).with_name(f"{name}.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The analysis harness: its made-up collections, and every check run over one.
_analysis = _sibling("analysis")


# --- Made-up keys -------------------------------------------------------------------
#
# The secret halves come from the names below, so anyone can make them: they
# are trusted nowhere but inside one_input, and fuzz/ isn't part of the
# installed tool.


class _Key:
    def __init__(self, name: str, key_id: bytes | None = None):
        seed = hashlib.sha256(f"compromise-checker fuzz key: {name}".encode()).digest()
        self.secret = Ed25519PrivateKey.from_private_bytes(seed)
        self.id = key_id or hashlib.sha256(seed).digest()[:8]
        raw = self.secret.public_key().public_bytes_raw()
        self.line = base64.b64encode(b"Ed" + self.id + raw).decode()
        self.public = public_key(self.line)

    def sign(self, data: bytes, comment: bytes = b"timestamp:1798891200\tfile:fuzz") -> bytes:
        sig = self.secret.sign(hashlib.blake2b(data, digest_size=64).digest())
        whole = self.secret.sign(sig + comment)
        return (
            b"untrusted comment: signature from a made-up key\n"
            + base64.b64encode(b"ED" + self.id + sig)
            + b"\ntrusted comment: "
            + comment
            + b"\n"
            + base64.b64encode(whole)
            + b"\n"
        )


ROOT = _Key("root")  # stands for the root key and the release key
OTHER = _Key("other")  # a pack key in the seed key list; trusted for nothing else
THIRD = _Key("third")
SHARED = _Key("shared", key_id=THIRD.id)  # another key under the third's key id
KEYS = (ROOT, OTHER, THIRD, SHARED)


# --- What is read ---------------------------------------------------------------------

_COLLECTIONS: dict[str, tuple] = {}

# The host-state seed's host is Ubuntu 24.04 with a vulnerable PHP. The same
# host told otherwise, so a pack's other paths have something to judge: with
# the fixed PHP installed two days into the window, and as Rocky Linux 9.
_FIXED = (
    (b'"version": "8.3.6-0ubuntu0.24.04.5"', b'"version": "8.3.6-0ubuntu0.24.04.6"'),
    (b'"previous": "8.3.6-0ubuntu0.24.04.4"', b'"previous": "8.3.6-0ubuntu0.24.04.5"'),
)
_ROCKY = (
    (b'"ID": "ubuntu", "VERSION_ID": "24.04"', b'"ID": "rocky", "VERSION_ID": "9.6"'),
    (b'"os_id": "ubuntu"', b'"os_id": "rocky"'),
    (b'"os_version_id": "24.04"', b'"os_version_id": "9.6"'),
    (b'"manager": "dpkg", "name": "php8.3-fpm", "arch": "amd64"',
     b'"manager": "rpm", "name": "php-fpm", "arch": "x86_64"'),
    (b'"manager": "dpkg", "action": "upgrade", "name": "php8.3-fpm", "arch": "amd64"',
     b'"manager": "rpm", "action": "upgrade", "name": "php-fpm", "arch": "x86_64"'),
    (b'"version": "8.3.6-0ubuntu0.24.04.5"', b'"version": "8.3.14-1.el9_6"'),
    (b'"previous": "8.3.6-0ubuntu0.24.04.4"', b'"previous": "8.3.13-1.el9_6"'),
)  # fmt: skip


def _told(seed: bytes, changes: tuple = ()) -> tuple[list, Any]:
    """The seed collection with some of its records' text changed, parsed."""
    lines = []
    for line in _analysis._stream._unpack(seed):
        for old, new in changes:
            line = line.replace(old, new)
        lines.append(line)
    events, snapshot, problem = _analysis.parsed([_analysis._pack(_analysis._repair(lines))])
    if problem or len(lines) < 10:
        raise AssertionError(f"a collection of the harness's didn't read: {problem}")
    return events, snapshot


def _collections() -> dict[str, tuple]:
    """Made-up collections for a pack to be in force over, each (events,
    snapshot, the events before, the snapshot before). The one before is the
    same host without its SSH key and with other web files, so that since
    then a key was added, a script changed and another removed. The first
    has both seeds' events and says web logs and program starts were
    collected, so rules over them are judged rather than left as gaps."""
    if not _COLLECTIONS:
        seeds = _analysis.seeds()
        state = seeds["seed-host-state"]
        logged, _, _ = _analysis.parsed([seeds["seed-logs"]])
        lines = []
        for line in _analysis._stream._unpack(state):
            if b'"authorized_key"' in line:
                continue
            if b'"web_file"' in line and b"/up.php" in line:
                lines.append(line.replace(b"/up.php", b"/old.php"))
                line = line.replace(b"cdcd", b"abab")
            lines.append(line)
        before, earlier, problem = _analysis.parsed([_analysis._pack(_analysis._repair(lines))])
        if problem or len(lines) < 10:
            raise AssertionError(f"the harness's earlier collection didn't read: {problem}")
        for name, changes in (("ubuntu", ()), ("fixed", _FIXED), ("rocky", _ROCKY)):
            events, snapshot = _told(state, changes)
            then = before, earlier
            if name == "fixed":  # so was it at the check before, which came after the fix
                then = _told(_analysis._pack(_analysis._repair(lines)), changes)
            if name == "ubuntu":
                events = sorted(events + logged, key=lambda e: (e.corrected or "", e.source))
                snapshot.live["web_logs_summary"] = {
                    "access_logs_opted_in": True, "access_sent": 1, "error_sent": 1,
                }  # fmt: skip
                snapshot.live["exec_records_summary"] = {"starts": 1}
            _COLLECTIONS[name] = (events, snapshot, *then)
    return _COLLECTIONS


_CHECKS: list[dict] = []


def _checks() -> dict:
    if not _CHECKS:
        _CHECKS.append(load_checks())
    return _CHECKS[0]


def in_force(pack: Any, others: tuple = ()) -> dict[str, list]:
    """Every check over each made-up collection with `pack` in force (and
    `others` beside it): each collection's findings. A check that fails is
    a failure."""
    found = {}
    for name, (events, snapshot, before, earlier) in _collections().items():
        found[name], _ = _analysis._evaluate(
            events, snapshot, before, earlier, packs=[pack, *others]
        )
    return found


def _pack(_choice: int, data: bytes) -> None:
    pack = read_pack(data)
    # A pack naming a check, variant or section this version doesn't have is
    # refused when it is added (packs.store.add), so it is never in force.
    if not reference_problems(pack, _checks()):
        # Beside the analysis harness's own pack too, as several are in force at once.
        in_force(pack, (_analysis.PACK,) if _choice & 1 and pack.id != _analysis.PACK.id else ())


def _index(_choice: int, data: bytes) -> None:
    index = read_index(data)
    for entry in index.packs:
        pack_path(entry.id)
    _ = (NOW - index.issued).days  # how old it is, as a pull works out


def _signer(choice: int) -> _Key:
    """The key that signs a file the tool checks before reading: the trusted
    one, or now and then one that isn't trusted for it."""
    return OTHER if choice % 8 == 7 else ROOT


def _key_list(choice: int, data: bytes) -> None:
    signer = _signer(choice)
    kept = trust.ROOT_KEYS
    trust.ROOT_KEYS = (ROOT.line,)  # for this call only
    try:
        keys = trust.read_key_list(data, signer.sign(data))
    finally:
        trust.ROOT_KEYS = kept
    if signer is not ROOT:
        raise AssertionError("a key list signed by a key that isn't the root key was read")
    keys.trusted()


def _manifest(choice: int, data: bytes) -> None:
    signer = _signer(choice)
    manifest = releases.read_manifest(data, signer.sign(data), keys=[ROOT.public])
    if signer is not ROOT:
        raise AssertionError("a manifest signed by a key that isn't the release key was read")
    releases.version_key(manifest.version)
    if manifest.wheel_name not in manifest.files:
        raise AssertionError("a manifest was read that doesn't list its wheel")


# What the made-up keys really signed (a file's hash and a trusted comment,
# by key) and the two signatures each made: Ed25519 gives one signature for
# one key and message, so a signature file that checks out must hold exactly
# these. One that holds anything else was accepted without being checked.
_SIGNED: dict[tuple[bytes, bytes, bytes], tuple[bytes, bytes]] = {}


def _signed_input(key: _Key, data: bytes, comment: bytes) -> bytes:
    made = key.sign(data, comment)
    lines = made.split(b"\n")
    _SIGNED[key.public.raw, hashlib.blake2b(data, digest_size=64).digest(), comment] = (
        base64.b64decode(lines[1])[10:],
        base64.b64decode(lines[3]),
    )
    return made + b"\0" + data


def _signature(choice: int, data: bytes) -> None:
    """The input is a signature file, a NUL, then the file it signs; the
    choice's bits say which of the made-up keys are trusted."""
    signature, _, signed = data.rpartition(b"\0")
    trusted = [key.public for bit, key in enumerate(KEYS) if choice >> bit & 1]
    result = verify(signed, signature, trusted)
    if result.key not in trusted:
        raise AssertionError("a signature checked out for a key that isn't trusted")
    said = (
        result.key.raw,
        hashlib.blake2b(signed, digest_size=64).digest(),
        result.trusted_comment.encode(),
    )
    if said not in _SIGNED:
        raise AssertionError("a signature checked out that no key made")
    lines = [line.rstrip(b"\r") for line in signature.split(b"\n")]
    try:
        held = base64.b64decode(lines[1])[10:], base64.b64decode(lines[3])
    except (ValueError, IndexError):
        held = None
    if held != _SIGNED[said]:
        raise AssertionError("a signature checked out that isn't the one the key made")
    if (
        THIRD.public in trusted
        and SHARED.public in trusted
        and result.key.key_id == THIRD.public.key_id
    ):
        raise AssertionError("a key id two trusted keys share was used")


def _public_key(_choice: int, data: bytes) -> None:
    key = public_key(data.decode("utf-8", "replace"))
    if len(key.raw) != 32 or public_key(key.text) != key:
        raise AssertionError("a public key was read that doesn't read back the same")


# name, reader, what it may raise
MODES = (
    ("pack", _pack, PackError),
    ("index", _index, PullError),
    ("key-list", _key_list, trust.TrustError),
    ("manifest", _manifest, releases.ReleaseError),
    ("signature", _signature, SignatureError),
    ("public-key", _public_key, SignatureError),
)
_NAMES = [name for name, _, _ in MODES]


def one_input(data: bytes) -> None:
    if len(data) < 2:
        return
    _, reader, allowed = MODES[data[0] % len(MODES)]
    try:
        reader(data[1], data[2:])
    except allowed:
        pass


# --- The mutator ----------------------------------------------------------------------
#
# Bytes changed at random seldom leave a YAML or JSON file one that reads, or
# a signature's base64 the right length, so most inputs would stop at the
# first check. This one also changes a file's values and shape and writes it
# out again, and changes what a signature's base64 holds.

_HIDDEN = (chr(0x202E), chr(0x200B), chr(0xFEFF), chr(0x2028), chr(0x85), chr(0xA0))

# Pieces put into text: what the patterns for versions, globs, addresses,
# times and names treat specially.
_PIECES = (
    "*", "?", "*a*a*a*a*a*a*a*a*a*b", "**********", "~", ":", "1:", "0:", "-", "+", ".", "^", "_",
    " ", "\t", "\n", "\r", "\0", "/", "..", "é", chr(0x1F600), *_HIDDEN, "0", "00", "9" * 20,
    "a" * 200, "a" * 5000, "https://", "http://", "https://example.com:0/", "https://localhost/",
    "https://ex_ample.com/", "https://example.com/" + "a/" * 40, "https://user@example.com/",
    "CVE-2026-1", "CVE-2026-100001", "ubuntu:", "ubuntu:24.04", "rhel:10", "debian:12",
    "php8.3-fpm", "el9_6", "0ubuntu0.", "1:8.3.6-0ubuntu0.24.04.6", "8.3.6~rc1-1", "8.3.6-1^2",
    "17.3.10", "017.3", "1.2.3.4.5.6.7", "Z", "+00:00", "-23:59", "2026-02-30", "T25:00:00Z",
    "web.", "process.exec", "pack.", "10m", "8d", "9999999d", "0s", "on", "Off", "true", "null",
)  # fmt: skip

# Values put in place of others, whatever was there.
_VALUES = (
    None, True, False, 0, 1, -1, 2, 99999, 100000, 2**31, 10**18, 10**30, 0.0, 1.0, 1.5, 10.0,
    10.000001, 100.0, 1e308, float("inf"), float("nan"), "", "x", "*", [], {}, [[]],
    {"a": {"b": {}}}, date(2026, 12, 21), "2026-12-21", "2026-12-20T00:00:00Z",
    "2026-12-20T00:00:00", "9999-12-31T23:59:59Z", "0001-01-01T00:00:00Z",
    ROOT.line, OTHER.line, THIRD.line, SHARED.line, ROOT.public.key_id, OTHER.public.key_id,
    "a" * 64, "0.1.15", "checker-0.1.15-py3-none-any.whl", "release.json",
)  # fmt: skip

# Lines put into a YAML file as text: what the reader refuses by its shape.
_YAML_LINES = (
    "a: &x [1, 2]", "b: *x", "<<: {a: 1}", "? [1, 2]\n: 3", "1: 2", "true: 1", "format: 1",
    "id: !!python/object:os.system x", "issued: !!timestamp 2026-99-99", "x: !!binary =",
    "x: !!int 0x10", "x: 0o17", "x: 1_000", "x: 190:20:30", "x: yes", "x: ~", "---", "...",
    "x: " + "[" * 14 + "]" * 14, "x: " + "{a: " * 14 + "1" + "}" * 14, "\t", "x: |\n  text",
    "x: 1e400", "x: -.inf", "x: .nan", "x: 2026-12-21", "x: 2026-12-21 10:00:00 +25",
)  # fmt: skip

# Text put into a JSON file as is.
_JSON_TEXT = (
    "[" * 2000, '{"a":' * 2000, "[" * 60000, '{"a":' * 12000, "1" * 5000, "1e999", "-0", "NaN",
    "Infinity", '"\\ud800"', '{"schema": 1, "schema": 2}', chr(0xFEFF), " ", "\n", "//",
    '{"files": {"../x": {}}}',
)  # fmt: skip


def mutate(data: bytes, max_size: int, seed: int, mutate_bytes) -> bytes:
    rng = random.Random(seed)  # noqa: S311 (not for security)
    if len(data) < 2 or rng.random() < 0.3:
        return mutate_bytes(data, max_size)
    name = _NAMES[data[0] % len(MODES)]
    if rng.random() < 0.05:
        head = bytes([data[0], rng.randrange(256)])  # another choice of keys or signer
        return head + data[2:]
    body = data[2:]
    if name in ("pack", "index", "key-list"):
        changed = _change_yaml(body, rng)
    elif name == "manifest":
        changed = _change_json(body, rng)
    elif name == "signature":
        changed = _change_signature(body, rng, mutate_bytes)
    else:
        changed = _change_key(body, rng)
    if changed is None or len(changed) + 2 > max_size:
        return mutate_bytes(data, max_size)
    return data[:2] + changed


# Times before, inside and after the made-up collections, and at the ends of
# what a date can be. A file's own times are read as times, so text won't do.
_TIMES = (
    datetime(2026, 12, 20, tzinfo=UTC), datetime(2026, 12, 22, 18, 19, 32, tzinfo=UTC),
    datetime(2027, 1, 2, 12, 0, tzinfo=UTC), datetime(2027, 1, 2, 12, 0, 1, tzinfo=UTC),
    datetime(2027, 6, 1, tzinfo=UTC), datetime(2020, 1, 1, tzinfo=UTC),
    datetime(1, 1, 1, tzinfo=UTC), datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC),
    datetime(2026, 12, 21, 7, 43), date(2026, 12, 21), date(1, 1, 1), date(9999, 12, 31),
)  # fmt: skip

_KNOWN: list[tuple[str, ...]] = []


def _known() -> tuple[str, ...]:
    """Names the tool knows, which a changed pack must use to be put in
    force at all: checks and their variants, snapshot sections, what a
    detection can need, event types and fields."""
    if not _KNOWN:
        from checker.packs.format import NEEDS
        from checker.snapshot import SECTIONS

        checks = _checks()
        variants = {v for check in checks.values() for v in check.variants}
        events = {e.type for e in _collections()["ubuntu"][0]}
        fields = {f for e in _collections()["ubuntu"][0] for f in e.fields}
        words = [
            *checks, *variants, *SECTIONS, *NEEDS, *events, *fields, "web.", "login.",
            "while_exposed", "since_exposed", "present", "absent", "added", "changed", "removed",
            "cant_judge", "not_affected", "ubuntu:24.04", "ubuntu:22.04", "rhel:9", "php8.3-fpm",
            "php-fpm", "8.3.6-0ubuntu0.24.04.5", "8.3.6-0ubuntu0.24.04.6", "8.3.14-1.el9_6",
            "8.3.15-1.el9_6", "1:8.3.14-1.el9_6", "check", "variant", "needs", "events",
            "snapshot", "window_end", "affected_from", "versions",
        ]  # fmt: skip
        _KNOWN.append(tuple(sorted(set(words))))
    return _KNOWN[0]


def _nodes(tree: Any, found: list[tuple[Any, Any]], seen: set[int] | None = None) -> None:
    """Every (container, key or index) in the tree. A tree that holds one
    container in two places (YAML's aliases) isn't taken apart: a few lines
    of aliases to aliases write out as gigabytes."""
    seen = set() if seen is None else seen
    if isinstance(tree, dict | list):
        if id(tree) in seen or len(found) > 20_000:
            raise ValueError("a tree with aliases, or too large to change part by part")
        seen.add(id(tree))
    if isinstance(tree, dict):
        for key, value in tree.items():
            found.append((tree, key))
            _nodes(value, found, seen)
    elif isinstance(tree, list):
        for at, value in enumerate(tree):
            found.append((tree, at))
            _nodes(value, found, seen)


def _change_tree(tree: Any, rng: random.Random) -> Any:
    """One change to a file's values or shape, in place where it can be."""
    found: list[tuple[Any, Any]] = []
    _nodes(tree, found)
    if not found:
        return copy.deepcopy(rng.choice(_VALUES))  # a copy: later changes are in place
    holder, key = rng.choice(found)
    value = holder[key]
    way = rng.randrange(8)
    if way == 0:
        holder[key] = copy.deepcopy(rng.choice(_VALUES))
    elif way == 1:  # another part of the file, here too
        other, other_key = rng.choice(found)
        holder[key] = copy.deepcopy(other[other_key])
    elif way == 2 and isinstance(holder, dict):
        if rng.random() < 0.5:
            del holder[key]
        elif rng.random() < 0.5:
            holder[rng.choice(("extra", "format", "id", "x" * 70, ""))] = copy.deepcopy(value)
        else:  # the same value under another name
            holder[rng.choice((*holder, *_known()))] = holder.pop(key)
    elif isinstance(value, str) and way == 3:
        holder[key] = rng.choice(_known())  # a name the tool knows, where another was
    elif isinstance(value, datetime | date):
        holder[key] = rng.choice(_TIMES)
    elif isinstance(value, str):
        at = rng.randrange(len(value) + 1)
        piece = rng.choice(_PIECES)
        if way < 5:
            holder[key] = value[:at] + piece + value[at:]
        elif way < 7:
            holder[key] = value[:at] + piece
        else:
            holder[key] = piece
    elif isinstance(value, bool) or value is None:
        holder[key] = copy.deepcopy(rng.choice(_VALUES))
    elif isinstance(value, int | float):
        holder[key] = rng.choice(
            (value + 1, value - 1, -value, value * 1000, value / 3, str(value))
        )
    elif isinstance(value, list):
        if not value or way == 3:
            value.append(copy.deepcopy(rng.choice(_VALUES)))
        elif way == 4:
            del value[rng.randrange(len(value))]
        elif way == 5:
            value.append(copy.deepcopy(value[rng.randrange(len(value))]))
        elif way == 6:
            # Not past the largest input: the copies are made before the size is checked.
            many = min(rng.choice((2, 21, 51, 101, 501)), max(2, MAX_LEN // len(repr(value))))
            holder[key] = [copy.deepcopy(v) for _ in range(many) for v in value]
        else:
            rng.shuffle(value)
    else:
        holder[key] = copy.deepcopy(rng.choice(_VALUES))
    return tree


class _Dumper(yaml.SafeDumper):
    """Writes a value that is in the file twice out twice: the reader refuses
    the aliases PyYAML would write instead."""

    def ignore_aliases(self, data: Any) -> bool:
        return True


def _change_yaml(body: bytes, rng: random.Random) -> bytes | None:
    if rng.random() < 0.15:  # as text: what the reader refuses by its shape
        lines = body.split(b"\n")
        lines.insert(rng.randrange(len(lines) + 1), rng.choice(_YAML_LINES).encode())
        return b"\n".join(lines)
    try:
        tree = yaml.safe_load(body)
    except (
        yaml.YAMLError,
        ValueError,
        TypeError,
        RecursionError,
        AttributeError,
        OverflowError,
        KeyError,
    ):  # KeyError: PyYAML's own, for "!!bool maybe"
        return None
    try:
        for _ in range(rng.choice((1, 1, 1, 2, 4))):
            tree = _change_tree(tree, rng)
        text = yaml.dump(
            tree,
            Dumper=_Dumper,
            default_flow_style=rng.random() < 0.3,
            allow_unicode=True,
            sort_keys=False,
        )
    except (yaml.YAMLError, ValueError, TypeError, RecursionError, OverflowError):
        return None
    return text.encode("utf-8", "surrogatepass")


def _change_json(body: bytes, rng: random.Random) -> bytes | None:
    if rng.random() < 0.15:
        at = rng.randrange(len(body) + 1)
        return body[:at] + rng.choice(_JSON_TEXT).encode("utf-8") + body[at:]
    try:
        tree = json.loads(body)
    except (ValueError, RecursionError):
        return None
    try:
        if rng.random() < 0.15:
            _change_version(tree, rng)
        for _ in range(rng.choice((1, 1, 1, 2, 4))):
            tree = _change_tree(tree, rng)
        return json.dumps(tree, default=str, ensure_ascii=rng.random() < 0.5).encode(
            "utf-8", "surrogatepass"
        )
    except (ValueError, TypeError, RecursionError, OverflowError, KeyError, AttributeError):
        return None


def _change_version(tree: Any, rng: random.Random) -> None:
    """A manifest's version and its wheel's name changed together, so the
    version is read past the check that the wheel is listed."""
    version = rng.choice(("0.0.0", "10.20.30", "1.2.3", "0.1.16", "00.1.2", "1.2", "1.2.3.4"))
    files = tree["files"]
    old = f"checker-{tree['version']}-py3-none-any.whl"
    files[f"checker-{version}-py3-none-any.whl"] = files.pop(old)
    tree["version"] = version


def _change_blob(line: bytes, rng: random.Random) -> bytes:
    """What a base64 line holds, changed, and written as base64 again."""
    try:
        blob = bytearray(base64.b64decode(line, validate=False))
    except ValueError:
        blob = bytearray(line)
    way = rng.randrange(7)
    if way == 0 and blob:
        blob[rng.randrange(len(blob))] ^= 1 << rng.randrange(8)
    elif way == 1:
        blob[:2] = rng.choice((b"Ed", b"ED", b"ed", b"eD", b"", b"E"))
    elif way == 2 and len(blob) >= 10:
        blob[2:10] = rng.choice(KEYS).id  # another key's id on this signature
    elif way == 3:
        del blob[rng.randrange(len(blob) + 1) :]
    elif way == 4:
        blob += bytes(rng.randrange(1, 40))
    elif way == 5:
        blob = bytearray(rng.randbytes(rng.choice((42, 64, 74))))
    text = base64.b64encode(bytes(blob))
    if way == 6:  # base64 written another way
        text = rng.choice(
            (
                text.rstrip(b"="),
                text + b"=",
                b" " + text + b" ",
                text[:30] + b"\n" + text[30:],
                text.replace(b"+", b"-").replace(b"/", b"_"),
                text + b"\t",
            )
        )
    return text


def _change_signature(body: bytes, rng: random.Random, mutate_bytes) -> bytes | None:
    signature, nul, signed = body.rpartition(b"\0")
    if not nul:
        return None
    lines = signature.split(b"\n")
    way = rng.randrange(10)
    if way < 3 and len(lines) > 1:
        lines[1] = _change_blob(lines[1], rng)
    elif way < 5 and len(lines) > 3:
        lines[3] = _change_blob(lines[3], rng)
    elif way == 5 and len(lines) > 2:
        lines[2] = rng.choice((
            b"trusted comment: ", b"trusted comment:", b"trusted comment: " + b"c" * 1025,
            b"trusted comment: \xff", b"trusted comment: " + _HIDDEN[0].encode(),
            lines[2] + b"x", lines[2].upper(), mutate_bytes(lines[2], len(lines[2]) + 16),
        ))  # fmt: skip
    elif way == 6:
        at = rng.randrange(len(lines) + 1)
        if rng.random() < 0.5 and lines:
            del lines[min(at, len(lines) - 1)]
        else:
            lines.insert(at, rng.choice((b"", b"untrusted comment: again", lines[at % len(lines)])))
    elif way == 7:
        lines = [line + b"\r" for line in lines[:-1]] + lines[-1:]
    elif way == 8:
        signed = mutate_bytes(signed, len(signed) + 16)
    else:  # another input's signature over this file, or its file under this signature
        other = rng.choice([s for name, s in seeds().items() if name.startswith("seed-signature")])
        theirs, _, their_file = other[2:].rpartition(b"\0")
        if rng.random() < 0.5:
            lines = theirs.split(b"\n")
        else:
            signed = their_file
    return b"\n".join(lines) + b"\0" + signed


def _change_key(body: bytes, rng: random.Random) -> bytes | None:
    lines = body.split(b"\n")
    way = rng.randrange(5)
    at = max(0, len(lines) - 2) if lines[-1] == b"" else len(lines) - 1
    if way < 3:
        lines[at] = _change_blob(lines[at], rng)
    elif way == 3:
        lines.insert(
            rng.randrange(len(lines) + 1), rng.choice((b"", b"untrusted comment: x", lines[at]))
        )
    else:
        lines = [line + rng.choice((b"\r", b" ", b"\t")) for line in lines]
    return b"\n".join(lines)


# --- Seeds ------------------------------------------------------------------------
#
# Made up, never a real pack, index, key list or release. The packs are for
# the analysis harness's made-up host, so that their detections have something
# to find.

_PACK_PACKAGES = """\
format: 1
id: fuzz-packages-2026-12
version: 3
title: "Fuzz: a made-up threat to packages"
published: 2026-12-21
cves: [CVE-2026-100001, CVE-2026-100002]
exposure:
  window_start: 2026-12-20T00:00:00Z
  first_seen_in_wild: 2026-12-21T07:43:00Z
  likelihood_ratio: 5
  other_builds: cant_judge
  packages:
    - release: "ubuntu:24.04"
      binary_names: [php8.3-fpm, libapache2-mod-php8.3]
      versions: "8.3.*"
      fixed: "8.3.6-0ubuntu0.24.04.6"
      source: https://example.com/notice
    - release: "rhel:9"
      binary_names: [php-fpm]
      fixed: "8.3.15-1.el9_6"
      source: https://example.com/errata
    - release: "ubuntu:22.04"
      binary_names: [ca-certificates]
      fixed: "20261201"
      native: true
      source: https://example.com/notice-2
  stale_code: {programs: ["php-fpm*"]}
mitigations:
  - id: upload-progress-off
    setting: {kind: php_ini, name: session.upload_progress.enabled}
    expect: "off"
    default: "on"
    covers: [CVE-2026-100001]
    text: Turn off upload progress tracking until PHP is fixed.
detections:
  - id: worker-child
    check: web.worker_child
    likelihood_ratio: 30
  - id: logins-by-password
    title: Password logins while the host was exposed
    events:
      any_of:
        - type: ssh.login.accepted
          fields: {method: {equals: password}}
        - type: "login."
          fields: {host: {glob: "203.0.113.*"}}
      count: {at_least: 1, within: 2h}
      by: user
    counts: while_exposed
    likelihood_ratio: 4
  - id: requests
    title: Requests the attack makes
    events:
      any_of:
        - type: web.request
          fields: {path: {prefix: "/"}}
    needs: [web_access_log]
    likelihood_ratio: 3
remediation:
  - Upgrade PHP to a fixed package and restart every PHP worker.
references:
  - https://example.com/advisory
"""

_PACK_APPLICATION = """\
format: 1
id: fuzz-application-2026-12
version: 1
title: "Fuzz: a made-up threat to a web application"
published: 2026-12-21
exposure:
  window_start: 2026-12-20T00:00:00Z
  window_end: 2027-06-01T00:00:00Z
  likelihood_ratio: 8
  applications:
    - name: ExampleApp
      folder: "exampleapp_v*"
      versions: "2.3.*"
      affected_from: "2.3.0"
      fixed: "2.3.40"
      source: https://example.com/notice
    - name: ExampleApp
      folder: "exampleapp_v*"
      versions: "2.*"
      fixed: null
      source: https://example.com/notice
detections:
  - id: new-key
    title: An SSH key added since the baseline
    snapshot:
      section: authorized_keys
      key: {glob: "* SHA256:*"}
      fields: {type: {prefix: ssh-}}
      state: added
    likelihood_ratio: 10
  - id: script-in-web-root
    title: A script in the web root
    snapshot:
      section: web_files
      key: {glob: "/var/www/*.php"}
      state: present
    likelihood_ratio: 6
  - id: script-changed
    title: A script in the web root changed
    snapshot:
      section: web_files
      fields: {mode: {equals: "0644"}}
      state: changed
    likelihood_ratio: 6
  - id: script-removed
    title: A script was removed from the web root
    snapshot:
      section: web_files
      key: {prefix: /var/www/}
      state: removed
    counts: while_exposed
    likelihood_ratio: 3
  - id: no-listener
    title: No listener on a port
    snapshot:
      section: listeners
      key: {equals: "tcp 0.0.0.0:9"}
      state: absent
    likelihood_ratio: 2
remediation:
  - Upgrade the application.
references:
  - https://example.com/advisory
"""

_INDEX = f"""\
format: 1
serial: 7
issued: 2026-12-21T10:00:00Z
packs:
  - id: fuzz-packages-2026-12
    version: 3
    sha256: {hashlib.sha256(_PACK_PACKAGES.encode()).hexdigest()}
  - id: fuzz-application-2026-12
    version: 1
    sha256: {hashlib.sha256(_PACK_APPLICATION.encode()).hexdigest()}
withdrawn:
  - id: fuzz-old-2026-11
    reason: Superseded by a made-up pack.
    version: 2
"""

_KEY_LIST = f"""\
format: 1
serial: 3
issued: 2026-12-01
pack_keys:
  - name: Made-up pack key (2026)
    public_key: {OTHER.line}
revoked:
  - key_id: {THIRD.public.key_id}
    since: 2026-11-15
    reason: A made-up key, retired.
"""

_MANIFEST = json.dumps(
    {
        "schema": 1,
        "version": "0.1.15",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "published": "2026-12-06",
        "prerelease": False,
        "security_fix": True,
        "files": {
            "checker-0.1.15-py3-none-any.whl": {"sha256": "ab" * 32, "size": 1234567},
            "requirements.lock": {"sha256": "cd" * 32, "size": 4321},
            "install.py": {"sha256": "ef" * 32, "size": 0},
        },
    },
    indent=1,
)

_SIGNED_FILE = b"a made-up file\n"


def seeds() -> dict[str, bytes]:
    def head(name: str, choice: int = 0) -> bytes:
        return bytes([_NAMES.index(name), choice])

    every_key = 0b1111
    return {
        "seed-pack-packages": head("pack") + _PACK_PACKAGES.encode(),
        "seed-pack-application": head("pack") + _PACK_APPLICATION.encode(),
        "seed-index": head("index") + _INDEX.encode(),
        "seed-key-list": head("key-list") + _KEY_LIST.encode(),
        "seed-key-list-other-signer": head("key-list", 7) + _KEY_LIST.encode(),
        "seed-manifest": head("manifest") + _MANIFEST.encode(),
        "seed-signature": head("signature", every_key)
        + _signed_input(ROOT, _SIGNED_FILE, b"timestamp:1798891200\tfile:made-up"),
        "seed-signature-other-key": head("signature", 0b0011)
        + _signed_input(OTHER, _PACK_APPLICATION.encode(), "a comment, é".encode()),
        "seed-signature-shared-key-id": head("signature", every_key)
        + _signed_input(THIRD, b"", b""),
        "seed-signature-one-of-two": head("signature", 0b0100)
        + _signed_input(THIRD, _SIGNED_FILE, b"timestamp:1798891200"),
        "seed-signature-comment-ends-in-a-space": head("signature", 0b0001)
        + _signed_input(ROOT, _SIGNED_FILE, b"a comment "),
        "seed-public-key": head("public-key") + ROOT.line.encode(),
        "seed-public-key-file": head("public-key")
        + f"untrusted comment: minisign public key {OTHER.public.key_id}\n{OTHER.line}\n".encode(),
    }


seeds()  # the made-up keys' signatures are known before any input is read
