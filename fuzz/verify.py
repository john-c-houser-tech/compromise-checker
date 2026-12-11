"""Fuzz harness: the distributions' package data, as the off-server checks
read it (checker/verify): rpm headers and payloads, .deb archives, Ubuntu's
signed lists and package indexes, compressed streams, Launchpad's answers,
a vault's folder listing, gpgv's status lines and armored keys.

A mirror, or whoever sits on the network path, writes some of these bytes
before anything vouches for them: an rpm's first bytes (the headers are read
to find the signature), a vault's listing, Launchpad's answer. The rest is
read after a signature or a signed hash has checked out, so its author is the
distribution. Whatever any of it raises, checker.verify.Verifier turns into
"couldn't check it", so an unexpected error here is an ordinary bug; an input
that runs long or uses much memory would hold a verification run up.

The first byte picks what is read, the second a choice the reader's part
makes (which lookup, how much of the file the first download gives, which
compression). The rpm lookups run whole, against a made-up site that serves
the input, with the one call to gpgv answered "good" for the length of the
call: a real signature can't be made up, and what is read after it is the
point. A reader may raise only its own error; anything else is a failure.

See docs/fuzzing.md and plans/fuzzing-scorecard-plan-2026-12-05.md.
"""

import hashlib
import json
import lzma
import random
import struct
import zlib
from datetime import UTC, datetime

from checker.verify import deb, gpg, rpm

try:  # Python 3.14 has zstd; before it, the backport (same interface)
    from compression import zstd
except ImportError:
    from backports import zstd

MAX_LEN = 64 * 1024

NOW = datetime(2027, 1, 2, 12, 0, tzinfo=UTC)
CAP = 1024 * 1024  # what the decompress mode lets a stream unpack to

# The package the rpm lookups ask for, and the folder whose files they want.
PACKAGE = ("rocky", "9", "pam", "1.5.1-29.el9_4", "x86_64")
PREFIX = "/etc/"
VAULT_LIST = rpm.SYSTEMS["rocky"]["vault_list"]
SIGNER = "0" * 40  # what the stand-in for gpgv answers


# --- What is read ---------------------------------------------------------------------


class _Site:
    """A made-up mirror: the input is the package, in one repository; the
    first download gives `cut` bytes of it, as a range request would."""

    def __init__(self, package: bytes | None, cut: int, listing: bytes | None = None):
        self.package, self.cut, self.listing = package, cut, listing

    def get(self, url: str, limit: int, first: int | None = None) -> bytes | None:
        if url == VAULT_LIST:
            return self.listing
        if self.package is None or "/BaseOS/" not in url or "/pub/rocky/9/" not in url:
            return None
        if first is None:
            return self.package[:limit]
        return self.package[: min(limit, self.cut if first == rpm.FIRST_FETCH else first)]


_CUTS = (rpm.LEAD + 16, rpm.LEAD + 17, 128, 256, 1024, 4096, MAX_LEN, MAX_LEN)


def _good_signature(signature: bytes, data: bytes, names) -> str:
    return SIGNER


def _rpm(choice: int, data: bytes) -> None:
    lookup = rpm.Rpm(_Site(data, _CUTS[choice >> 1 & 7]), vaults=False)
    kept = gpg.verify_detached
    gpg.verify_detached = _good_signature  # for this call only
    try:
        if choice & 1:
            files, _, _ = lookup.contents(*PACKAGE, PREFIX)
            if any(not path.startswith(PREFIX) for path in files):
                raise AssertionError("a file from outside the folder asked for")
        else:
            files, _, _ = lookup.files(*PACKAGE)
            for path, entry in files.items():
                if not path.startswith("/") or "/../" in path + "/":
                    raise AssertionError("a path that isn't inside the system")
                if not (
                    entry.keys() <= {"sha256", "mode"} or entry.keys() in ({"link"}, {"ghost"})
                ):
                    raise AssertionError("a file entry of no known kind")
    finally:
        gpg.verify_detached = kept
    # needed_bytes and split_package must agree on where the headers end.
    need = rpm.needed_bytes(data)
    _, main = rpm.split_package(data)
    if need != main.end:
        raise AssertionError("needed_bytes and split_package disagree")


def _vault(_choice: int, data: bytes) -> None:
    """The package is in no current repository, so the vault's listing (the
    input) is read for the minor releases to ask."""
    rpm.Rpm(_Site(None, 0, data)).files(*PACKAGE)


def _deb(_choice: int, data: bytes) -> None:
    for path, entry in deb.deb_files(data).items():
        if not path.startswith("/") or ".." in path.split("/"):
            raise AssertionError("a path that isn't inside the system")
        if not (entry.keys() == {"sha256", "mode"} or entry.keys() == {"link"}):
            raise AssertionError("a file entry of no known kind")


_ENDINGS = (".zst", ".xz", ".gz", "data.tar", ".bz2")


def _unpack(choice: int, data: bytes) -> None:
    """A compressed list, then read as a Packages file, as Ubuntu._load does."""
    out = deb.decompress(data, "Packages" + _ENDINGS[choice % len(_ENDINGS)], CAP)
    if len(out) > CAP:
        raise AssertionError("unpacked to more than the limit")
    deb.packages_index(out.decode("utf-8", "replace"))


def _release(_choice: int, data: bytes) -> None:
    for digest, size in deb.release_hashes(data, "noble-updates").values():
        if len(digest) != 64 or size < 0:
            raise AssertionError("a hash or size that isn't one")


def _launchpad(_choice: int, data: bytes) -> None:
    """Launchpad's answer about a version's publishing, read for the dated
    copies to ask (Ubuntu._copies)."""
    lookup = deb.Ubuntu(_Answer(data), now=NOW)
    copies = lookup._copies("noble", "pam", "1.5.3-5ubuntu5.1", "amd64")
    if len(copies) > deb.MAX_COPIES:
        raise AssertionError("more dated copies than the limit")
    for base, suites in copies:
        if not base.startswith(deb.SNAPSHOT + "/2") or suites[0] not in _SUITES:
            raise AssertionError("a dated copy's address that isn't one")


_SUITES = {"noble" + ending for ending in deb.POCKETS.values()}


class _Answer:
    def __init__(self, data: bytes):
        self.data = data

    def get(self, url: str, limit: int, first: int | None = None) -> bytes | None:
        return self.data[:limit]


_PINNED = ("ubuntu-2018",)


def _status(_choice: int, data: bytes) -> None:
    """gpgv's status lines: only one valid signature by a pinned key passes."""
    text = data.decode("utf-8", "replace")
    signer = gpg._signer(text, _PINNED)
    if signer != gpg.KEYS[_PINNED[0]][0]:
        raise AssertionError("a signer that isn't the pinned key")
    lines = [line.split() for line in text.splitlines()]
    words = [parts[1] for parts in lines if len(parts) > 1 and parts[0] == "[GNUPG:]"]
    valid = [parts for parts in lines if parts[:2] == ["[GNUPG:]", "VALIDSIG"] and len(parts) > 2]
    refusing = {"BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY"}
    if len(valid) != 1 or refusing & set(words):
        raise AssertionError("a signature passed that gpgv didn't call the one valid one")


def _armor(_choice: int, data: bytes) -> None:
    gpg.dearmor(data.decode("utf-8", "replace"))


# name, reader, what it may raise. dearmor reads only the key files shipped
# with the tool, and says ValueError for base64 that isn't.
MODES = (
    ("rpm", _rpm, rpm.PackageError),
    ("vault", _vault, rpm.PackageError),
    ("deb", _deb, deb.PackageError),
    ("unpack", _unpack, deb.PackageError),
    ("release", _release, deb.PackageError),
    ("launchpad", _launchpad, ()),
    ("status", _status, gpg.SignatureError),
    ("armor", _armor, (gpg.SignatureError, ValueError)),
)
_NAMES = [name for name, _, _ in MODES]


def one_input(data: bytes) -> None:
    if len(data) < 2:
        return
    _, reader, allowed = MODES[data[0] % len(MODES)]
    # A few kilobytes of zstd can unpack to the readers' whole limit (512 MiB
    # for a .deb's data), which the tool allows and the fuzzer's memory
    # doesn't. The limits are lowered for this call only; the checks that
    # enforce them are the same.
    kept = deb.MAX_DATA, rpm.MAX_PAYLOAD
    deb.MAX_DATA = rpm.MAX_PAYLOAD = 4 * CAP
    try:
        reader(data[1], data[2:])
    except allowed:
        pass
    finally:
        deb.MAX_DATA, rpm.MAX_PAYLOAD = kept


# --- Building the formats -------------------------------------------------------------
#
# By hand where a library's output could differ from one version to the next
# (the compressors'), so the seeds are the same bytes everywhere.


def _gzip(data: bytes) -> bytes:
    """A gzip stream of stored (not compressed) blocks."""
    out = bytearray(b"\x1f\x8b\x08\0\0\0\0\0\0\xff")
    pieces = [data[at : at + 65535] for at in range(0, len(data), 65535)] or [b""]
    for number, piece in enumerate(pieces):
        last = number == len(pieces) - 1
        out += bytes([last]) + struct.pack("<HH", len(piece), len(piece) ^ 0xFFFF) + piece
    return bytes(out) + struct.pack("<II", zlib.crc32(data), len(data) & 0xFFFFFFFF)


def _zstd(data: bytes) -> bytes:
    """A zstd frame of raw (not compressed) blocks, its content size given."""
    out = bytearray(b"\x28\xb5\x2f\xfd\xa0") + struct.pack("<I", len(data))
    pieces = [data[at : at + 65536] for at in range(0, len(data), 65536)] or [b""]
    for number, piece in enumerate(pieces):
        last = number == len(pieces) - 1
        out += struct.pack("<I", len(piece) << 3 | last)[:3] + piece
    return bytes(out)


def _xz(data: bytes) -> bytes:
    """An xz stream of one block of LZMA2's uncompressed chunks, no check."""

    def crc(part: bytes) -> bytes:
        return struct.pack("<I", zlib.crc32(part))

    def number(value: int) -> bytes:
        out = bytearray()
        while value >= 0x80:
            out.append(value & 0x7F | 0x80)
            value >>= 7
        return bytes(out + bytes([value]))

    def padded(part: bytes) -> bytes:
        return part + b"\0" * (-len(part) % 4)

    head = b"\x02\x00\x21\x01\x16\0\0\0"  # one filter, LZMA2, an 8 MiB dictionary
    block = bytearray()
    for at in range(0, len(data), 65536):
        piece = data[at : at + 65536]
        block += bytes([1 if at == 0 else 2]) + struct.pack(">H", len(piece) - 1) + piece
    block += b"\0"
    unpadded = len(head) + 4 + len(block)
    index = padded(b"\0" + number(1) + number(unpadded) + number(len(data)))
    foot = struct.pack("<I", (len(index) + 4) // 4 - 1) + b"\0\0"
    return (
        b"\xfd7zXZ\0" + b"\0\0" + crc(b"\0\0")
        + head + crc(head) + padded(bytes(block))
        + index + crc(index)
        + crc(foot) + foot + b"YZ"
    )  # fmt: skip


_PACKERS = {".gz": _gzip, ".zst": _zstd, ".xz": _xz}


def _tar_block(name: bytes, body: bytes = b"", kind: bytes = b"0", link: bytes = b"",
               mode: int = 0o644) -> bytes:  # fmt: skip
    """One ustar entry: its header block, then its contents padded to blocks."""
    head = bytearray(512)
    head[0 : len(name)] = name[:100]
    head[100:108] = b"%07o\0" % mode
    head[108:116] = head[116:124] = b"0000000\0"
    head[124:136] = b"%011o\0" % len(body)
    head[136:148] = b"00000000000\0"
    head[156:157] = kind
    head[157 : 157 + len(link)] = link[:100]
    head[257:265] = b"ustar\x0000"
    return bytes(_tar_sum(head)) + body + b"\0" * (-len(body) % 512)


def _tar_sum(head: bytearray) -> bytearray:
    head[148:156] = b" " * 8
    head[148:156] = b"%06o\0 " % sum(head)
    return head


def _pax(records: dict[str, str]) -> bytes:
    """A pax extended header's records, each with its own length in front."""
    out = b""
    for key, value in records.items():
        rest = f" {key}={value}\n".encode()
        size = len(rest) + 1
        while len(str(size)) + len(rest) != size:
            size = len(str(size)) + len(rest)
        out += str(size).encode() + rest
    return out


def _tar(entries: list[bytes]) -> bytes:
    return b"".join(entries) + b"\0" * 1024


def _ar(members: dict[str, bytes]) -> bytes:
    out = b"!<arch>\n"
    for name, body in members.items():
        head = f"{name:<16}{0:<12}{0:<6}{0:<6}{644:<8}{len(body):<10}".encode() + b"`\n"
        out += head + body + (b"\n" if len(body) % 2 else b"")
    return out


def _header(tags: list[tuple[int, int, bytes, int]]) -> bytes:
    """An rpm header structure from (tag, type, data, count)."""
    index, store = b"", b""
    for tag, kind, data, count in tags:
        index += struct.pack(">IIII", tag, kind, len(store), count)
        store += data
    return b"\x8e\xad\xe8\x01\0\0\0\0" + struct.pack(">II", len(tags), len(store)) + index + store


def _strs(*values: str) -> bytes:
    return b"".join(v.encode() + b"\0" for v in values)


def _cpio(entries: list[tuple[str, int, bytes]]) -> bytes:
    """A "new ASCII" cpio archive of (name, mode, contents), as rpm writes."""
    out = bytearray()
    for name, mode, body in [*entries, ("TRAILER!!!", 0, b"")]:
        raw = name.encode() + b"\0"
        fields = [0, mode, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(raw), 0]
        out += b"070701" + b"".join(b"%08X" % f for f in fields) + raw
        out += b"\0" * (-len(out) % 4) + body
        out += b"\0" * (-len(out) % 4)
    return bytes(out)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _package(
    files: dict[str, bytes | None], links: dict[str, str], ending: str, epoch=None
) -> bytes:
    """A made-up rpm of PACKAGE: `files` {path: contents, or None for a ghost},
    `links` {path: target}, its payload packed as `ending` says. The header
    signature is filler: the harness answers for gpgv."""
    _, _, name, evr, arch = PACKAGE
    version, release = evr.split("-")
    paths = sorted([*files, *links])
    dirs = sorted({p.rsplit("/", 1)[0] + "/" for p in paths})
    modes = [0o120777 if p in links else 0o100644 for p in paths]
    payload = _PACKERS[ending](
        _cpio(
            [("." + p, 0o100644, files[p]) for p in paths if files.get(p) is not None]
            + [("." + p, 0o120777, links[p].encode()) for p in links]
        )
    )
    count = len(paths)
    compressor = {v: k for k, v in rpm.COMPRESSORS.items()}[ending]
    main = _header(
        [
            (rpm.NAME, 6, _strs(name), 1),
            (rpm.VERSION, 6, _strs(version), 1),
            (rpm.RELEASE, 6, _strs(release), 1),
            (rpm.ARCH, 6, _strs(arch), 1),
            (rpm.FILEMODES, 3, struct.pack(f">{count}H", *modes), count),
            (
                rpm.FILEDIGESTS,
                8,
                _strs(*[_sha(files[p]) if files.get(p) is not None else "" for p in paths]),
                count,
            ),  # fmt: skip
            (
                rpm.FILEFLAGS,
                4,
                struct.pack(
                    f">{count}I",
                    *[rpm.GHOST if p in files and files[p] is None else 0 for p in paths],
                ),
                count,
            ),  # fmt: skip
            (rpm.FILELINKTOS, 8, _strs(*[links.get(p, "") for p in paths]), count),
            (
                rpm.DIRINDEXES,
                4,
                struct.pack(f">{count}I", *[dirs.index(p.rsplit("/", 1)[0] + "/") for p in paths]),
                count,
            ),  # fmt: skip
            (rpm.BASENAMES, 8, _strs(*[p.rsplit("/", 1)[1] for p in paths]), count),
            (rpm.DIRNAMES, 8, _strs(*dirs), len(dirs)),
            (rpm.FILEDIGESTALGO, 4, struct.pack(">I", rpm.SHA256), 1),
            (rpm.PAYLOADFORMAT, 6, _strs("cpio"), 1),
            (rpm.PAYLOADCOMPRESSOR, 6, _strs(compressor), 1),
            (rpm.PAYLOADDIGEST, 8, _strs(_sha(payload)), 1),
            (rpm.PAYLOADDIGESTALGO, 4, struct.pack(">I", rpm.SHA256), 1),
        ]
        + ([(rpm.EPOCH, 4, struct.pack(">I", epoch), 1)] if epoch is not None else [])
    )
    signature = _header([(rpm.SIG_RSA, 7, b"filler, not a signature", 23)])
    body = b"\xed\xab\xee\xdb" + b"\0" * 92 + signature
    body += b"\0" * (-len(body) % 8)
    return body + main + payload


# --- The mutator ----------------------------------------------------------------------
#
# These formats hold lengths, offsets, checksums and hashes of their own
# parts, so bytes changed at random stop at the first of them. This one takes
# a file apart, changes a part, and puts it together again with the sums set
# right (most times), so the change reaches the code that reads the part.

_NUMBERS = (0, 1, 2, 7, 8, 9, 255, 256, 4096, 65535, 65536, 2**31 - 1, 2**31, 2**32 - 1)
_NAMES_IN_ARCHIVES = (
    b"../x", b"./../x", b"/etc/../../x", b"./etc/x/..", b"./" + b"a/" * 49, b"/abs", b"", b".",
    b"./", b"./etc/pam.d/\xff\xfe", b"x" * 100, b"./etc/passwd", b"TRAILER!!!", b"./etc//x",
)  # fmt: skip


def mutate(data: bytes, max_size: int, seed: int, mutate_bytes) -> bytes:
    rng = random.Random(seed)  # noqa: S311 (not for security)
    whole = mutate_bytes

    def mutate_bytes(piece: bytes, size: int) -> bytes:
        # The fuzzer makes a buffer of the size asked for. A size worked out
        # from a file's own fields (a cpio entry that says it holds 1.7 GiB)
        # must not reach it.
        return whole(piece, max(1, min(size, max_size)))

    if len(data) < 2 or rng.random() < 0.3:
        return mutate_bytes(data, max_size)
    if rng.random() < 0.05:
        return bytes([data[0], rng.randrange(256)]) + data[2:]
    name, body = _NAMES[data[0] % len(MODES)], data[2:]
    try:
        if name == "rpm":
            changed = _change_rpm(body, rng, mutate_bytes)
        elif name == "deb":
            changed = _change_deb(body, rng, mutate_bytes)
        elif name == "unpack":
            changed = _change_packed(body, data[1], rng, mutate_bytes)
        elif name == "launchpad":
            changed = _change_answer(body, rng)
        else:
            changed = _change_lines(body, rng, _LINES[name])
    except (deb.PackageError, rpm.PackageError, ValueError, struct.error, IndexError):
        changed = None  # a part that no longer comes apart: its bytes are changed instead
    if changed is None or len(changed) + 2 > max_size:
        return mutate_bytes(data, max_size)
    return data[:2] + changed


def _pack(data: bytes, ending: str, rng: random.Random) -> bytes:
    """Packed by the real compressor, now and then as more than one stream,
    with padding after it, or with something else after it."""
    if ending == ".zst":
        out = zstd.compress(data)
    elif ending == ".xz":
        out = lzma.compress(data, format=lzma.FORMAT_XZ)
    elif ending == ".gz":
        packer = zlib.compressobj(wbits=31)
        out = packer.compress(data) + packer.flush()
    else:
        return data
    way = rng.randrange(12)
    if way == 0:
        half = len(data) // 2
        return _pack(data[:half], ending, rng) + _pack(data[half:], ending, rng)
    if way == 1:
        return out + b"\0" * rng.choice((1, 4, 512))
    if way == 2:
        return out + rng.choice((b"x", b"\0x", out[:8], _PACKERS[ending](b"")[:-1]))
    if way == 3:
        return out[: rng.randrange(len(out) + 1)]
    return out


def _entries(header: rpm.Header) -> list[list[int]]:
    return [[tag, kind, where, n] for tag, (kind, where, n) in header.tags.items()]


def _written(entries: list[list[int]], store: bytes, count=None, size=None) -> bytes:
    index = b"".join(struct.pack(">IIII", *(v & 0xFFFFFFFF for v in e)) for e in entries)
    said = struct.pack(">II", len(entries) if count is None else count,
                       len(store) if size is None else size)  # fmt: skip
    return b"\x8e\xad\xe8\x01\0\0\0\0" + said + index + store


def _with(header: rpm.Header, new: dict[int, tuple[int, bytes, int]]) -> bytes:
    """The header with these tags' values replaced (or added), at the end of
    its data."""
    entries, store = _entries(header), bytearray(header.store)
    for tag, (kind, value, n) in new.items():
        entries = [e for e in entries if e[0] != tag] + [[tag, kind, len(store), n]]
        store += value
    return _written(entries, bytes(store))


_TEXTS = (
    "", "/", "../", "/etc/../x", "x/y", ".", "..", "a" * 300, "cpio", "tar", "zstd", "xz", "gzip",
    "bzip2", "pam", "1.5.1", "29.el9_4", "x86_64", "noarch", "0" * 64, "A" * 64, "g" * 64,
)  # fmt: skip


def _change_header(header: rpm.Header, rng: random.Random, mutate_bytes) -> bytes:
    entries, store = _entries(header), bytearray(header.store)
    way = rng.randrange(6)
    if way == 0 and entries:  # a tag's type, place or count
        entry = rng.choice(entries)
        field = rng.randrange(1, 4)
        near = (entry[field] + 1, max(0, entry[field] - 1), len(store), len(store) - 1)
        entry[field] = rng.choice(range(10)) if field == 1 else rng.choice(_NUMBERS + near)
    elif way == 1 and store:
        at = rng.randrange(len(store))
        end = at + rng.choice((1, 4, 16, 64))
        store[at:end] = mutate_bytes(bytes(store[at:end]), end - at + 8)
    elif way == 2 and entries:  # a value of another kind, or other text or numbers
        entry = rng.choice(entries)
        # An entry's own count may be any number by now: as many values would fill memory.
        many = rng.choice((1, 1, 2, min(entry[3], 4096), min(entry[3], 4096) + 1))
        if rng.random() < 0.5:
            value = b"".join(rng.choice(_TEXTS).encode() + b"\0" for _ in range(many))
            entry[1:] = [rng.choice((6, 8, 9)), len(store), many]
        else:
            wide = rng.choice((3, 4))
            code = "H" if wide == 3 else "I"
            numbers = [rng.choice(_NUMBERS) & (0xFFFF if wide == 3 else 0xFFFFFFFF)
                       for _ in range(many)]  # fmt: skip
            value = struct.pack(f">{many}{code}", *numbers)
            entry[1:] = [wide, len(store), many]
        store += value
    elif way == 3 and entries:
        if rng.random() < 0.5:
            entries.remove(rng.choice(entries))
        else:
            entries.append(list(rng.choice(entries)))
    elif way == 4:
        count = rng.choice((len(entries) + 1, 0, rpm.MAX_TAGS, rpm.MAX_TAGS + 1, 2**32 - 1))
        size = rng.choice((len(store) + 1, max(0, len(store) - 1), rpm.MAX_HEADER + 1, 2**32 - 1))
        if rng.random() < 0.5:
            return _written(entries, bytes(store), count=count)
        return _written(entries, bytes(store), size=size)
    else:
        rng.shuffle(entries)
    return _written(entries, bytes(store))


def _cpio_entries(data: bytes) -> list[tuple[int, int, int, int]]:
    """(start, name start, contents start, end) of each entry, as far as they read."""
    found, at = [], 0
    while data[at : at + 6] == b"070701" and len(data) >= at + 110:
        try:
            size, name_size = int(data[at + 54 : at + 62], 16), int(data[at + 94 : at + 102], 16)
        except ValueError:
            break
        body_at = (at + 110 + name_size + 3) & ~3
        end = (body_at + size + 3) & ~3
        # Within the data, whatever the entry says of itself.
        found.append((at, at + 110, min(body_at, len(data)), min(end, len(data))))
        if end <= at or end > len(data):
            break
        at = end
    return found


def _change_cpio(data: bytes, rng: random.Random, mutate_bytes) -> bytes:
    entries = _cpio_entries(data)
    if not entries:
        return mutate_bytes(data, len(data) + 64)
    start, name_at, body_at, end = rng.choice(entries)
    way = rng.randrange(6)
    if way == 0:  # one of the header's thirteen numbers
        field = start + 6 + 8 * rng.randrange(13)
        value = rng.choice((b"%08X" % rng.choice(_NUMBERS), b"-0000007", b"0000000G", b"0x000010",
                            b"        ", b"+0000010"))  # fmt: skip
        return data[:field] + value + data[field + 8 :]
    if way == 1:  # another name, the entry written again around it
        name = rng.choice(_NAMES_IN_ARCHIVES) + rng.choice((b"\0", b"\0", b""))
        head = bytearray(data[start:name_at])
        head[94:102] = b"%08X" % len(name)
        body = data[body_at : body_at + int(data[start + 54 : start + 62], 16)]
        entry = bytes(head) + name
        entry += b"\0" * (-len(entry) % 4) + body
        return data[:start] + entry + b"\0" * (-len(entry) % 4) + data[end:]
    if way == 2:
        return data[:body_at] + mutate_bytes(data[body_at:end], end - body_at + 16) + data[end:]
    if way == 3:
        return data[:end] + data[start:end] + data[end:]  # the entry twice
    if way == 4:
        return data[:start] + data[end:]
    return data[: entries[-1][0]]  # no trailer


def _change_rpm(body: bytes, rng: random.Random, mutate_bytes) -> bytes | None:
    signature, main = rpm.split_package(body)
    before, payload = body[: main.start], body[main.end :]
    way = rng.randrange(8)
    if way < 3:
        return before + _change_header(main, rng, mutate_bytes) + payload
    if way == 3:
        changed = body[: rpm.LEAD] + _change_header(signature, rng, mutate_bytes)
        return changed + b"\0" * (-len(changed) % 8) + main.blob + payload
    # The payload: unpacked, changed, packed again, and the header's hashes of
    # it set right (most times), so the change is read rather than refused.
    ending = rpm.COMPRESSORS.get(main.one(rpm.PAYLOADCOMPRESSOR) or "")
    if ending is None:
        return None
    plain = _change_cpio(deb.decompress(payload, "payload" + ending, 4 * CAP), rng, mutate_bytes)
    ending = rng.choice(list(_PACKERS)) if rng.random() < 0.3 else ending
    payload = _pack(plain, ending, rng)
    new: dict[int, tuple[int, bytes, int]] = {}
    if rng.random() < 0.85:
        compressor = {v: k for k, v in rpm.COMPRESSORS.items()}[ending]
        new[rpm.PAYLOADDIGEST] = (8, _strs(_sha(payload)), 1)
        new[rpm.PAYLOADCOMPRESSOR] = (6, _strs(compressor), 1)
    if rng.random() < 0.7:
        inside = {}
        for start, name_at, body_at, _ in _cpio_entries(plain):
            name = plain[name_at : plain.index(b"\0", name_at)].decode("utf-8", "replace")
            size = int(plain[start + 54 : start + 62], 16)
            inside[name.removeprefix(".")] = _sha(plain[body_at : body_at + size])
        bases, dirs = main.strings(rpm.BASENAMES) or [], main.strings(rpm.DIRNAMES) or []
        indexes, digests = main.ints(rpm.DIRINDEXES) or [], main.strings(rpm.FILEDIGESTS) or []
        if len(bases) == len(indexes) == len(digests) and all(i < len(dirs) for i in indexes):
            paths = [dirs[i] + base for i, base in zip(indexes, bases, strict=True)]
            fresh = [inside.get(p, d) if d else d for p, d in zip(paths, digests, strict=True)]
            new[rpm.FILEDIGESTS] = (8, _strs(*fresh), len(fresh))
    return before + (_with(main, new) if new else main.blob) + payload


def _tar_headers(data: bytes) -> list[tuple[int, int]]:
    """(header's start, entry's end) of each entry, as far as they read."""
    found, at = [], 0
    while at + 512 <= len(data) and data[at : at + 512].strip(b"\0"):
        try:
            size = int(data[at + 124 : at + 136].strip(b" \0") or b"0", 8)
        except ValueError:
            size = 0
        end = at + 512 + max(0, size) + (-size % 512)  # a size can be written with a minus
        found.append((at, end))
        at = end
    return found


_PAX = (
    {"path": "./etc/pam.d/long-" + "a" * 120}, {"path": "../x"}, {"path": "/x/../../y"},
    {"linkpath": "../../x"}, {"size": "-1"}, {"size": "99999999999"}, {"size": "x"},
    {"mtime": "1e400"}, {"uid": "x"}, {"hdrcharset": "BINARY"}, {"path": "x\0y"},
    {"GNU.sparse.major": "1", "GNU.sparse.minor": "0", "GNU.sparse.name": "./etc/sparse",
     "GNU.sparse.realsize": "99999"},
    {"GNU.sparse.map": "0,1,2,x"}, {"GNU.sparse.size": "8", "GNU.sparse.numblocks": "99",
                                    "GNU.sparse.offset": "0", "GNU.sparse.numbytes": "x"},
    {"comment": "c" * 600},
)  # fmt: skip


def _change_tar(data: bytes, rng: random.Random, mutate_bytes) -> bytes:
    headers = _tar_headers(data)
    if not headers:
        return mutate_bytes(data, len(data) + 512)
    at, end = rng.choice(headers)
    head = bytearray(data[at : at + 512])
    rest = data[at + 512 : end]
    way = rng.randrange(9)
    if way == 0:
        head[156:157] = bytes([rng.choice(b"0125346xgLKSDVMN7\0A")])
    elif way == 1:
        name = rng.choice(_NAMES_IN_ARCHIVES)[:100]
        head[0:100] = name + b"\0" * (100 - len(name))
    elif way == 2:
        name = rng.choice(_NAMES_IN_ARCHIVES)[:100]
        head[157:257] = name + b"\0" * (100 - len(name))
    elif way == 3:  # the size, in octal or in the binary form GNU tar writes
        head[124:136] = rng.choice((
            b"%011o\0" % rng.choice(_NUMBERS), b"77777777777\0", b"99999999999\0", b" " * 12,
            b"\x80" + rng.choice(_NUMBERS).to_bytes(11, "big"), b"\xff" * 12, b"-0000000001\0",
        ))  # fmt: skip
    elif way == 4:
        field = rng.choice(((100, 108), (108, 116), (136, 148), (329, 337), (345, 500)))
        head[field[0] : field[1]] = mutate_bytes(bytes(head[field[0] : field[1]]), 8)[
            : field[1] - field[0]
        ].ljust(field[1] - field[0], b"\0")
    elif way == 5:
        rest = mutate_bytes(rest, len(rest) + 16)
        rest += b"\0" * (-len(rest) % 512)
    elif way == 6:  # a pax or GNU header in front, saying other things about it
        if rng.random() < 0.7:
            extra = _tar_block(b"./PaxHeaders/x", _pax(rng.choice(_PAX)), rng.choice((b"x", b"g")))
        else:
            long = rng.choice(_NAMES_IN_ARCHIVES) + b"a" * rng.choice((0, 200, 5000)) + b"\0"
            extra = _tar_block(b"././@LongLink", long, rng.choice((b"L", b"K")))
        return data[:at] + extra + data[at:]
    elif way == 7:
        return data[:end] + data[at:end] + data[end:]
    else:
        return data[:at] + data[end:]
    if rng.random() < 0.9:
        _tar_sum(head)
    return data[:at] + bytes(head) + rest + data[end:]


def _change_deb(body: bytes, rng: random.Random, mutate_bytes) -> bytes | None:
    members = deb.ar_members(body)
    names = [n for n in members if n.startswith("data.tar")]
    way = rng.randrange(10)
    if way == 0 or not names:  # the archive around it
        extra = rng.choice(("data.tar.bz2", "data.tar", "data.tar.xz", "control.tar.xz", "x" * 16))
        if rng.random() < 0.5 and names:
            members[extra] = members.pop(names[0])
        else:
            members[extra] = rng.choice(list(members.values()))
        out = _ar(members)
        return out[:-1] if rng.random() < 0.2 else out
    name = names[0]
    plain = _change_tar(deb.decompress(members[name], name, 4 * CAP), rng, mutate_bytes)
    ending = rng.choice((".zst", ".xz", ".gz", ""))
    return _ar({n: b for n, b in members.items() if n != name}
               | {"data.tar" + ending: _pack(plain, ending, rng)})  # fmt: skip


_STANZAS = (
    "Package: pam\nVersion: 1.5.3-5ubuntu5.1\nArchitecture: amd64\nFilename: pool/p.deb\n"
    "Size: 12\nSHA256: " + "ab" * 32 + "\n",
    "Package: x\nVersion: 1\nArchitecture: all\nFilename: ../x\nSize: -1\nSHA256: x\n",
    "Package: x\n continued\n\tand again\nSize: " + chr(0xB2) + "\n",
    "Size: " + "9" * 5000 + "\nPackage: y\nVersion: 1\nArchitecture: amd64\nFilename: f\n"
    "SHA256: 0\n",
    "Package\nVersion\n", ":\n", "Package: pam\r\nVersion: 1\r\n",
)  # fmt: skip


def _change_packed(body: bytes, choice: int, rng: random.Random, mutate_bytes) -> bytes | None:
    ending = _ENDINGS[choice % len(_ENDINGS)]
    if ending not in _PACKERS:
        return None
    plain = deb.decompress(body, "Packages" + ending, 4 * CAP)
    way = rng.randrange(4)
    if way == 0:
        plain = mutate_bytes(plain, len(plain) + 64)
    elif way == 1:
        stanzas = plain.split(b"\n\n")
        stanzas.insert(rng.randrange(len(stanzas) + 1), rng.choice(_STANZAS).encode())
        plain = b"\n\n".join(stanzas)
    elif way == 2:
        plain = plain * min(rng.choice((2, 50)), max(1, 4 * CAP // max(1, len(plain))))
    return _pack(plain, ending, rng)


_DATES = (
    "2026-12-01T10:00:00+00:00", "2026-12-01T10:00:00.123456+00:00", "2026-12-01T10:00:00",
    "2023-03-01T00:00:00+00:00", "2023-03-01T00:00:30+00:00", "2022-01-01T00:00:00+00:00",
    "2027-01-02T12:00:00+00:00", "2027-01-02T11:59:00+00:00", "2030-01-01T00:00:00+00:00",
    "0001-01-01T00:00:00+23:59", "9999-12-31T23:59:59-23:59", "0001-01-01T00:00:00",
    "9999-12-31T23:59:59.999999+00:00", "2026-12-01", "2026-12-01T10:00:00Z", "20261201T100000Z",
    "2026-12-01T24:00:00+00:00", "2026-W49-2", "", "x", None, 0, 1.5, True, [], {},
    "1.5.3-5ubuntu5.1", "Release", "Updates", "Security", "Proposed", "Backports",
)  # fmt: skip


def _change_answer(body: bytes, rng: random.Random) -> bytes | None:
    tree = json.loads(body)
    way = rng.randrange(6)
    entries = tree.get("entries") if isinstance(tree, dict) else None
    if way == 0 or not isinstance(entries, list) or not entries:
        tree = rng.choice(([], {}, {"entries": {}}, {"entries": [1, None, "x", []]}, 1, None,
                           {"entries": [{}] * 60}, tree))  # fmt: skip
    elif way == 1:
        entries.extend(dict(e) if isinstance(e, dict) else e for e in entries * rng.choice((1, 9)))
    else:
        item = rng.choice(entries)
        if isinstance(item, dict):
            key = rng.choice((*item, "date_removed", "pocket"))
            if way == 2:
                item.pop(key, None)
            else:
                item[key] = rng.choice(_DATES)
        else:
            entries[entries.index(item)] = {}
    return json.dumps(tree).encode()


_DIGITS = (chr(0xB2), chr(0x663), chr(0xFF11), chr(0x2460))  # digits that aren't 0-9

# Lines put into a text the reader takes line by line.
_LINES = {
    "release": (
        "Suite: noble-updates", "Suite: noble", "Suite:", "Suite", "SHA256:", "MD5Sum:", "SHA256",
        " " + "ab" * 32 + " 12 main/binary-amd64/Packages.xz", " " + "AB" * 32 + " 0 x",
        " " + "ab" * 32 + " " + "9" * 5000 + " x", " x 1 y", " " + "ab" * 32 + " 1",
        *(" " + "ab" * 32 + f" {digit} main/binary-amd64/Packages.gz" for digit in _DIGITS),
        "\tSHA256:", " ", "", ":", "Suite: noble-updates\r", " " + "ab" * 32 + " -1 x",
        " " + "é" * 64 + " 1 x",
    ),
    "vault": (
        'href="9.4/"', 'href="9.10/"', 'href="9.0/"', 'href="10.1/"', 'href="9.4"', 'HREF="9.5/"',
        '<a href="9.3/">9.3/</a>', 'href="9.' + "9" * 5000 + '/"', 'href="9.-1/"', "href='9.6/'",
        *(f'href="9.{digit}/"' for digit in _DIGITS), 'href="9.4/" ' * 500, 'href="9./"',
    ),
    "status": (
        "[GNUPG:] VALIDSIG " + "0" * 40 + " 2026-12-01 1 0 4 1 8 01 " + gpg.KEYS[_PINNED[0]][0],
        "[GNUPG:] VALIDSIG " + gpg.KEYS[_PINNED[0]][0].lower(), "[GNUPG:] VALIDSIG",
        "[GNUPG:] VALIDSIG " + "A" * 40, "[GNUPG:] GOODSIG x y", "[GNUPG:] BADSIG x y",
        "[GNUPG:] ERRSIG x", "[GNUPG:] EXPSIG x", "[GNUPG:] EXPKEYSIG x", "[GNUPG:] REVKEYSIG x",
        "[GNUPG:] NO_PUBKEY x", "[GNUPG:]", " [GNUPG:] VALIDSIG x", "[GNUPG:]\tVALIDSIG\tx",
        "[gnupg:] BADSIG", "x [GNUPG:] BADSIG", "[GNUPG:] NEWSIG", "[GNUPG:] BADSIG\r",
        "[GNUPG:]" + chr(0xA0) + "BADSIG x", "[GNUPG:]" + chr(0x2028) + "[GNUPG:] BADSIG x",
    ),
    "armor": (
        "-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----", "",
        "Version: x", "=abcd", "AAAA", "A", "====", "-----BEGIN PGP", "-----END PGP", " AAAA ",
        "é", "AA\0A",
    ),
}  # fmt: skip


def _change_lines(body: bytes, rng: random.Random, pieces: tuple[str, ...]) -> bytes:
    lines = body.split(b"\n")
    way = rng.randrange(5)
    at = rng.randrange(len(lines))
    if way < 2:
        lines.insert(at, rng.choice(pieces).encode())
    elif way == 2:
        lines[at] = rng.choice(pieces).encode()
    elif way == 3:
        del lines[at]
    else:
        lines.insert(at, lines[rng.randrange(len(lines))])
    return b"\n".join(lines)


# --- Seeds ------------------------------------------------------------------------
#
# Made up, never a real package, list or answer.

_PAM_D = b"auth required pam_unix.so\n"
_FILES = {
    "/etc/pam.d/system-auth": _PAM_D,
    "/etc/security/limits.conf": b"# made up\n",
    "/usr/lib64/security/pam_unix.so": b"\x7fELF made up",
    "/var/log/tallylog": None,  # a ghost: listed, not shipped
}
_LINKS = {"/etc/pam.d/password-auth": "system-auth"}

_DEB_TAR = _tar(
    [
        _tar_block(b"./", kind=b"5", mode=0o755),
        _tar_block(b"./etc/pam.d/common-auth", _PAM_D),
        _tar_block(
            b"./usr/lib/x86_64-linux-gnu/security/pam_unix.so", b"\x7fELF made up", mode=0o755
        ),  # fmt: skip
        _tar_block(b"./etc/pam.d/link", kind=b"2", link=b"common-auth"),
        _tar_block(b"./etc/pam.d/hard", kind=b"1", link=b"./etc/pam.d/common-auth"),
        _tar_block(b"./PaxHeaders/long", _pax({"path": "./etc/pam.d/" + "n" * 120}), b"x"),
        _tar_block(b"./etc/pam.d/short", b"long by its pax header\n"),
        _tar_block(b"././@LongLink", b"./etc/pam.d/" + b"g" * 120 + b"\0", b"L"),
        _tar_block(b"./etc/pam.d/cut", b"long by its GNU header\n"),
    ]
)

_PACKAGES = (
    "Package: pam\nVersion: 1.5.3-5ubuntu5.1\nArchitecture: amd64\n"
    "Description: made up\n and continued\nFilename: pool/main/p/pam/pam_1.5.3_amd64.deb\n"
    "Size: 1234\nSHA256: " + "ab" * 32 + "\n\n"
    "Package: base-files\nVersion: 13ubuntu10\nArchitecture: all\n"
    "Filename: pool/main/b/base-files/base-files_13ubuntu10_all.deb\n"
    "Size: 99\nSHA256: " + "CD" * 32 + "\n"
).encode()

_INRELEASE = (
    "Origin: Ubuntu\nLabel: Ubuntu\nSuite: noble-updates\nCodename: noble\n"
    "Date: Sat, 02 Jan 2027 10:00:00 UTC\nMD5Sum:\n"
    " " + "0" * 32 + "             1234 main/binary-amd64/Packages.xz\n"
    "SHA256:\n"
    " " + "ab" * 32 + "             1234 main/binary-amd64/Packages.xz\n"
    " " + "cd" * 32 + "            99999 universe/binary-amd64/Packages.xz\n"
).encode()

_LAUNCHPAD = json.dumps(
    {
        "start": 0,
        "total_size": 3,
        "entries": [
            {
                "binary_package_version": "1.5.3-5ubuntu5.1",
                "pocket": "Updates",
                "date_published": "2026-06-01T10:00:00.123456+00:00",
                "date_superseded": "2026-11-01T08:30:00+00:00",
                "date_removed": None,
            },
            {
                "binary_package_version": "1.5.3-5ubuntu5.1",
                "pocket": "Security",
                "date_published": "2026-05-30T10:00:00+00:00",
                "date_superseded": None,
                "date_removed": None,
            },
            {
                "binary_package_version": "1.5.3-5ubuntu5",
                "pocket": "Release",
                "date_published": "2024-04-20T10:00:00+00:00",
                "date_superseded": None,
                "date_removed": None,
            },
        ],
    },
    indent=1,
).encode()

_VAULT = (
    b'<html><body><a href="../">../</a>\n<a href="9.0/">9.0/</a>\n<a href="9.3/">9.3/</a>\n'
    b'<a href="9.4/">9.4/</a>\n<a href="9.10/">9.10/</a>\n<a href="10.0/">10.0/</a>\n'
    b"</body></html>\n"
)

_STATUS = (
    "[GNUPG:] NEWSIG\n[GNUPG:] KEY_CONSIDERED " + gpg.KEYS[_PINNED[0]][0] + " 0\n"
    "[GNUPG:] SIG_ID made-up 2026-12-01 1798891200\n[GNUPG:] GOODSIG 0000000000000000 made up\n"
    "[GNUPG:] VALIDSIG " + "1" * 40 + " 2026-12-01 1798891200 0 4 0 1 10 01 "
    + gpg.KEYS[_PINNED[0]][0] + "\n"
).encode()  # fmt: skip

_ARMOR = (
    b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: made up\n\n"
    b"bWFkZSB1cCwgbm90IGEga2V5IGF0IGFsbA==\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n"
)


def seeds() -> dict[str, bytes]:
    def head(name: str, choice: int = 0) -> bytes:
        return bytes([_NAMES.index(name), choice])

    whole = 7 << 1  # the first download gives the whole file
    return {
        "seed-rpm-files": head("rpm", whole) + _package(_FILES, _LINKS, ".zst"),
        "seed-rpm-files-in-two-downloads": head("rpm", 3 << 1) + _package(_FILES, _LINKS, ".gz"),
        "seed-rpm-contents-zstd": head("rpm", whole | 1) + _package(_FILES, _LINKS, ".zst"),
        "seed-rpm-contents-xz": head("rpm", whole | 1) + _package(_FILES, {}, ".xz"),
        "seed-rpm-contents-gzip": head("rpm", whole | 1) + _package(_FILES, _LINKS, ".gz"),
        "seed-rpm-other-epoch": head("rpm", whole) + _package(_FILES, {}, ".zst", epoch=1),
        "seed-vault": head("vault") + _VAULT,
        "seed-deb-zstd": head("deb")
        + _ar(
            {
                "debian-binary": b"2.0\n",
                "control.tar.zst": _zstd(_tar([])),
                "data.tar.zst": _zstd(_DEB_TAR),
            }
        ),  # fmt: skip
        "seed-deb-xz": head("deb") + _ar({"debian-binary": b"2.0\n", "data.tar.xz": _xz(_DEB_TAR)}),
        "seed-deb-gzip": head("deb")
        + _ar({"debian-binary": b"2.0\n", "data.tar.gz": _gzip(_DEB_TAR)}),
        "seed-deb-plain": head("deb") + _ar({"debian-binary": b"2.0\n", "data.tar": _DEB_TAR}),
        "seed-unpack-zstd": head("unpack", 0) + _zstd(_PACKAGES),
        "seed-unpack-xz": head("unpack", 1)
        + _xz(_PACKAGES[:300])
        + _xz(_PACKAGES[300:])
        + b"\0" * 4,
        "seed-unpack-gzip": head("unpack", 2) + _gzip(_PACKAGES),
        "seed-unpack-plain": head("unpack", 3) + _PACKAGES,
        "seed-unpack-unsupported": head("unpack", 4) + _PACKAGES,
        "seed-release": head("release") + _INRELEASE,
        "seed-launchpad": head("launchpad") + _LAUNCHPAD,
        "seed-status": head("status") + _STATUS,
        "seed-armor": head("armor") + _ARMOR,
    }
