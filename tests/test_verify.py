"""checker/verify: files checked against the distribution's own signed packages (#189).

Packages, signed lists and rpm headers are built here and signed with
throwaway keys made for the run (gpg is needed for that; gpgv for every
check). Two real files, saved from the distributions (tests/verify_fixtures),
check the parsers and the pinned keys against the real formats.

The attack tests follow the plan's list
(plans/pam-offserver-verify-plan-2026-11-21.md, "How the attacks fail").
"""

from __future__ import annotations

import hashlib
import io
import json
import lzma
import os
import shutil
import struct
import subprocess
import tarfile
import tempfile
import threading
import urllib.error
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from checker.verify import (
    Lookup,
    Official,
    Verifier,
    compare,
    deb,
    gpg,
    package_paths,
    pacman,
    rpm,
)
from checker.verify.fetch import FetchError, HttpFetcher

try:
    from compression import zstd
except ImportError:
    from backports import zstd

FIXTURES = Path(__file__).parent / "verify_fixtures"
UNIX = "/usr/lib/x86_64-linux-gnu/security/pam_unix.so"
PERMIT = "/usr/lib/x86_64-linux-gnu/security/pam_permit.so"
JAMMY_UNIX = "/lib/x86_64-linux-gnu/security/pam_unix.so"
RPM_UNIX = "/usr/lib64/security/pam_unix.so"
UNIX_BYTES = b"\x7fELF the real pam_unix"
PERMIT_BYTES = b"\x7fELF pam_permit: always yes"
TROJAN = b"\x7fELF pam_unix with a backdoor"
ARCHIVE = "http://archive.test/ubuntu"
SNAP = "https://snapshot.test/ubuntu"
LP = "https://launchpad.test/1.0"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# conftest's guard refuses any `gpg` run, so no test can use a password
# manager's key command. These are the test's own throwaway keys, in a
# private --homedir made here: never a key command, so the unguarded run,
# taken when this module loads (before the guard is put in place).
_run = subprocess.run

needs_gpgv = pytest.mark.skipif(shutil.which("gpgv") is None, reason="gpgv isn't installed")


# --- Throwaway keys -----------------------------------------------------------------------


class Keys:
    def __init__(self):
        if shutil.which("gpg") is None:
            if os.environ.get("CI"):
                raise RuntimeError("gpg is needed to sign the test data")
            pytest.skip("gpg isn't installed")
        # A short path: gpg-agent's socket lives in it.
        self.home = tempfile.mkdtemp(prefix="cvk", dir="/tmp")
        self.fpr = {}
        for name in ("good", "other"):
            self._gpg(
                "--quick-gen-key",
                f"{name} test key <{name}@test.invalid>",
                "ed25519",
                "sign",
                "never",
            )
            listing = self._gpg("--with-colons", "--list-keys", f"{name}@test.invalid").decode()
            self.fpr[name] = next(
                line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr")
            )
        self.public = {n: self._gpg("--export", f) for n, f in self.fpr.items()}

    def _gpg(self, *args, data: bytes | None = None) -> bytes:
        return _run(
            [
                "gpg",
                "--homedir",
                self.home,
                "--batch",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                *args,
            ],
            input=data,
            capture_output=True,
            check=True,
        ).stdout

    def clearsign(self, text: bytes, key: str = "good") -> bytes:
        return self._gpg("--local-user", self.fpr[key], "--clearsign", data=text)

    def detach(self, data: bytes, key: str = "good") -> bytes:
        return self._gpg("--local-user", self.fpr[key], "--detach-sign", data=data)

    def close(self):
        _run(["gpgconf", "--homedir", self.home, "--kill", "all"], capture_output=True)
        shutil.rmtree(self.home, ignore_errors=True)


@pytest.fixture(scope="session")
def keys():
    made = Keys()
    yield made
    made.close()


@pytest.fixture
def pinned(keys, monkeypatch):
    """Every pinned name stands for the throwaway "good" key."""
    monkeypatch.setattr(gpg, "KEYS", {n: (keys.fpr["good"], "-") for n in gpg.KEYS})
    monkeypatch.setattr(gpg, "_keyring", lambda names: keys.public["good"])
    return keys


# --- Building the distributions' formats --------------------------------------------------


def make_deb(files: dict[str, bytes], links: dict[str, str] | None = None) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for path, data in files.items():
            info = tarfile.TarInfo("." + path)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for path, target in (links or {}).items():
            info = tarfile.TarInfo("." + path)
            info.type, info.linkname = tarfile.SYMTYPE, target
            tar.addfile(info)
    return make_ar({"debian-binary": b"2.0\n", "data.tar.zst": zstd.compress(raw.getvalue())})


def make_ar(members: dict[str, bytes]) -> bytes:
    out = b"!<arch>\n"
    for name, body in members.items():
        head = f"{name:<16}{0:<12}{0:<6}{0:<6}{644:<8}{len(body):<10}".encode() + b"`\n"
        out += head + body + (b"\n" if len(body) % 2 else b"")
    return out


def packages_text(entries) -> bytes:
    stanzas = []
    for package, version, filename, data, arch in entries:
        stanzas.append(
            f"Package: {package}\nVersion: {version}\nArchitecture: {arch}\n"
            f"Filename: {filename}\nSize: {len(data)}\nSHA256: {sha(data)}\n"
        )
    return "\n".join(stanzas).encode()


def inrelease_text(suite: str, indexes: dict[str, bytes]) -> bytes:
    lines = [f"Origin: Ubuntu\nSuite: {suite}\nCodename: {suite.split('-')[0]}\nSHA256:"]
    lines += [f" {sha(d)} {len(d):>16} {n}" for n, d in indexes.items()]
    return ("\n".join(lines) + "\n").encode()


class Site:
    """A fake web: {url: bytes}, with the first-bytes form of a range request."""

    def __init__(self):
        self.files: dict[str, bytes] = {}
        self.asked: list[str] = []
        self.down = False
        self.errors: dict[str, FetchError] = {}  # {url: what asking it raises}
        self.redirect_missing: str | None = None  # a server that redirects what it doesn't hold

    def get(self, url, limit, first=None):
        self.asked.append(url)
        if self.down:
            raise FetchError("no network")
        if url in self.errors:
            raise self.errors[url]
        data = self.files.get(url)
        if data is None and self.redirect_missing and url.startswith(self.redirect_missing):
            refused = FetchError(f"{url}: refused a redirect to another host: https://archive.org")
            refused.redirected = True
            raise refused
        if data is None:
            return None
        if len(data) > limit and first is None:
            large = FetchError(f"{url}: larger than {limit} bytes")
            large.too_large = True
            raise large
        return data[:first] if first is not None else data

    def ubuntu(self, keys, base, suite, debs, key="good", inrelease=None, component="main"):
        """Publish `debs` [(package, version, {path: bytes}[, arch])] in a signed suite."""
        entries = []
        for package, version, files, *rest in debs:
            arch = rest[0] if rest else "amd64"
            data = make_deb(files)
            filename = f"pool/{component}/{package[0]}/{package}/{package}_{version}_{arch}.deb"
            self.files[f"{base}/{filename}"] = data
            entries.append((package, version, filename, data, arch))
        index = lzma.compress(packages_text(entries))
        name = f"{component}/binary-amd64/Packages.xz"
        self.files[f"{base}/dists/{suite}/{name}"] = index
        text = inrelease if inrelease is not None else inrelease_text(suite, {name: index})
        self.files[f"{base}/dists/{suite}/InRelease"] = keys.clearsign(text, key)


PAM = {UNIX: UNIX_BYTES, PERMIT: PERMIT_BYTES}


def ubuntu_verifier(site, **kw):
    kw.setdefault("ubuntu_snapshot", None)
    kw.setdefault("launchpad", None)
    return Verifier(None, fetcher=site, ubuntu_archive=ARCHIVE, **kw)


NOBLE = Lookup("ubuntu", "24.04", "libpam-modules", "1.5.3-5ubuntu5.7", "amd64")


# --- rpm headers --------------------------------------------------------------------------


def header(tags: list[tuple[int, int, bytes, int]]) -> bytes:
    index, store = b"", b""
    for tag, kind, data, count in tags:
        index += struct.pack(">IIII", tag, kind, len(store), count)
        store += data
    return b"\x8e\xad\xe8\x01\0\0\0\0" + struct.pack(">II", len(tags), len(store)) + index + store


def strs(*values: str) -> bytes:
    return b"".join(v.encode() + b"\0" for v in values)


def make_rpm(
    keys,
    name="pam",
    version="1.5.1",
    release="29.el9",
    arch="x86_64",
    files=None,
    algo=8,
    key="good",
    pad=0,
    epoch=None,
    ghosts=(),
) -> bytes:
    """`files` {path: bytes}; `ghosts` paths listed with no digest (%ghost)."""
    files = dict(files if files is not None else {RPM_UNIX: UNIX_BYTES})
    files.update({g: None for g in ghosts})
    paths = sorted(files)
    dirs = sorted({p.rsplit("/", 1)[0] + "/" for p in paths})
    main = header(
        [
            (rpm.NAME, 6, strs(name), 1),
            (rpm.VERSION, 6, strs(version), 1),
            (rpm.RELEASE, 6, strs(release), 1),
            (rpm.ARCH, 6, strs(arch), 1),
            (
                rpm.FILEMODES,
                3,
                struct.pack(f">{len(paths)}H", *[0o100755] * len(paths)),
                len(paths),
            ),
            (
                rpm.FILEDIGESTS,
                8,
                strs(*[sha(files[p]) if files[p] is not None else "" for p in paths]),
                len(paths),
            ),
            (
                rpm.FILEFLAGS,
                4,
                struct.pack(f">{len(paths)}I", *[rpm.GHOST if p in ghosts else 0 for p in paths]),
                len(paths),
            ),
            (rpm.FILELINKTOS, 8, strs(*[""] * len(paths)), len(paths)),
            (
                rpm.DIRINDEXES,
                4,
                struct.pack(
                    f">{len(paths)}I", *[dirs.index(p.rsplit("/", 1)[0] + "/") for p in paths]
                ),
                len(paths),
            ),
            (rpm.BASENAMES, 8, strs(*[p.rsplit("/", 1)[1] for p in paths]), len(paths)),
            (rpm.DIRNAMES, 8, strs(*dirs), len(dirs)),
            (rpm.FILEDIGESTALGO, 4, struct.pack(">I", algo), 1),
            (99999, 7, b"\0" * pad, pad),
        ]
        + ([(rpm.EPOCH, 4, struct.pack(">I", epoch), 1)] if epoch is not None else [])
    )
    signed = keys.detach(main, key)
    signature = header([(rpm.SIG_RSA, 7, signed, len(signed))])
    lead = b"\xed\xab\xee\xdb" + b"\0" * 92
    body = lead + signature
    body += b"\0" * ((8 - len(body) % 8) % 8)
    return body + main + b"payload that is never fetched"


ROCKY_URL = "https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/Packages/p/"
ROCKY = Lookup("rocky", "9", "pam", "1.5.1-29.el9", "x86_64")


# === The real formats, with the real pinned keys =========================================


@needs_gpgv
def test_real_ubuntu_inrelease_verifies_with_the_pinned_key():
    signed, signer = gpg.verify_clearsigned(
        (FIXTURES / "ubuntu-noble-updates.InRelease").read_bytes(), deb.KEYS
    )
    assert signer == gpg.KEYS["ubuntu-2018"][0]
    hashes = deb.release_hashes(signed, "noble-updates")
    assert len(hashes["main/binary-amd64/Packages.xz"][0]) == 64
    with pytest.raises(deb.PackageError, match="not noble-security"):
        deb.release_hashes(signed, "noble-security")


@needs_gpgv
def test_real_rocky_header_verifies_and_lists_pam_unix():
    data = (FIXTURES / "rocky-9-pam-1.5.1-29.el9.x86_64.rpm-header").read_bytes()
    files, signer = rpm.check_header(data, ("rocky-9",), "pam", "1.5.1-29.el9", "x86_64")
    assert signer == gpg.KEYS["rocky-9"][0]
    assert files[RPM_UNIX] == {
        "sha256": "d040eed6a5a3fd16e4cd2fa021bd56edc574dcc6d9eace71b14f2323fad3f30c",
        "mode": "0755",  # the header's FILEMODES, permission bits only (#250)
    }
    with pytest.raises(rpm.PackageError, match="header is for"):
        rpm.check_header(data, ("rocky-9",), "pam", "1.5.1-28.el9", "x86_64")
    with pytest.raises(rpm.PackageError, match="isn't pinned|failed"):
        rpm.check_header(data, ("almalinux-9",), "pam", "1.5.1-29.el9", "x86_64")


def test_every_pinned_key_file_holds_its_fingerprint(tmp_path):
    if shutil.which("gpg") is None:
        pytest.skip("gpg isn't installed")
    for name, (fingerprint, _) in gpg.KEYS.items():
        ring = tmp_path / f"{name}.gpg"
        ring.write_bytes(gpg._keyring([name]))
        listing = _run(
            ["gpg", "--homedir", str(tmp_path), "--with-colons", "--show-keys", str(ring)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        primary, after_pub = [], False  # each key's first fpr line after its pub line
        for line in listing.splitlines():
            if line.startswith(("pub", "sub")):
                after_pub = line.startswith("pub")
            elif line.startswith("fpr") and after_pub:
                primary.append(line.split(":")[9])
                after_pub = False
        if isinstance(fingerprint, str):
            assert primary[0] == fingerprint, name
        else:  # a set of keys (Arch's packagers, Omarchy's): the file holds exactly those
            assert sorted(primary) == sorted(fingerprint), name


# === Ubuntu =============================================================================


@needs_gpgv
def test_ubuntu_package_found_and_matched(pinned):
    site = Site()
    site.ubuntu(pinned, ARCHIVE, "noble-security", [("libpam-modules", NOBLE.version, PAM)])
    official = ubuntu_verifier(site).package(NOBLE)
    assert official.found, official.reason
    assert official.files[UNIX] == {"sha256": sha(UNIX_BYTES), "mode": "0644"}  # tar's default
    assert official.signer == pinned.fpr["good"]
    assert compare(official, UNIX, sha(UNIX_BYTES), {}) == "matched"
    assert compare(official, UNIX, sha(TROJAN), {}) == "differs"


@needs_gpgv
def test_the_suites_are_tried_in_turn(pinned):
    site = Site()
    site.ubuntu(pinned, ARCHIVE, "noble-security", [("other", "1", {"/x": b"x"})])
    site.ubuntu(pinned, ARCHIVE, "noble", [("libpam-modules", NOBLE.version, PAM)])
    assert ubuntu_verifier(site).package(NOBLE).found


@needs_gpgv
def test_jammy_paths_under_lib_match_only_where_the_server_reports_merged_usr(pinned):
    site = Site()
    lookup = Lookup("ubuntu", "22.04", "libpam-modules", "1.4.0-11ubuntu2.8", "amd64")
    site.ubuntu(
        pinned,
        ARCHIVE,
        "jammy-updates",
        [("libpam-modules", lookup.version, {JAMMY_UNIX: UNIX_BYTES})],
    )
    official = ubuntu_verifier(site).package(lookup)
    assert compare(official, UNIX, sha(UNIX_BYTES), {"/lib": "/usr/lib"}) == "matched"
    assert compare(official, UNIX, sha(UNIX_BYTES), {}) == "absent"
    # Only the fixed pairs: a made-up "merge" maps nothing.
    assert package_paths(UNIX, {"/usr/lib": "/opt"}) == [UNIX]


# --- The attacks -------------------------------------------------------------------------


@needs_gpgv
def test_attack_dpkg_diversion_owner_claims_vim(pinned):
    """1: the server says vim owns the module; vim's package has no such file."""
    site = Site()
    site.ubuntu(
        pinned, ARCHIVE, "noble-updates", [("vim", "2:9.1", {"/usr/bin/vim.basic": b"vim"})]
    )
    official = ubuntu_verifier(site).package(Lookup("ubuntu", "24.04", "vim", "2:9.1", "amd64"))
    assert compare(official, UNIX, sha(TROJAN), {}) == "absent"


@needs_gpgv
def test_attack_made_up_or_rebuilt_version_isnt_in_the_signed_lists(pinned):
    """2 and 3: a forged Version: line, or a rebuilt package with a bumped version."""
    site = Site()
    site.ubuntu(pinned, ARCHIVE, "noble-updates", [("libpam-modules", NOBLE.version, PAM)])
    forged = Lookup("ubuntu", "24.04", "libpam-modules", "1.5.3-5ubuntu5.8", "amd64")
    official = ubuntu_verifier(site).package(forged)
    assert not official.found
    assert "isn't in Ubuntu's archive" in official.reason


@needs_gpgv
def test_attack_list_signed_by_another_key(pinned):
    """3: a rebuilt archive signed by a key that isn't Ubuntu's."""
    site = Site()
    site.ubuntu(
        pinned, ARCHIVE, "noble-security", [("libpam-modules", NOBLE.version, PAM)], key="other"
    )
    official = ubuntu_verifier(site).package(NOBLE)
    assert not official.found
    assert "InRelease" in official.reason and "signature" in official.reason


@needs_gpgv
def test_attack_pam_permit_copied_over_pam_unix(pinned):
    """6: both files are in the same signed package; only the path's own file counts."""
    site = Site()
    site.ubuntu(pinned, ARCHIVE, "noble-security", [("libpam-modules", NOBLE.version, PAM)])
    official = ubuntu_verifier(site).package(NOBLE)
    assert compare(official, UNIX, sha(PERMIT_BYTES), {}) == "differs"


@needs_gpgv
def test_attack_module_from_another_release(pinned):
    """7: 22.04's pam_unix on a 24.04 server claiming 24.04's version."""
    site = Site()
    site.ubuntu(pinned, ARCHIVE, "noble-security", [("libpam-modules", NOBLE.version, PAM)])
    official = ubuntu_verifier(site).package(NOBLE)
    assert compare(official, UNIX, sha(b"\x7fELF jammy's pam_unix"), {}) == "differs"


@needs_gpgv
def test_attack_tampered_list_index_or_package(pinned):
    """8: someone between the checker and the mirror."""
    for target in ("InRelease", "Packages.xz", ".deb"):
        site = Site()
        site.ubuntu(pinned, ARCHIVE, "noble-security", [("libpam-modules", NOBLE.version, PAM)])
        url = next(u for u in site.files if u.endswith(target))
        data = bytearray(site.files[url])
        if target == "InRelease":
            at = data.index(b"Suite: noble-security") + len("Suite: ")
            data[at : at + 5] = b"NOBLE"
        else:
            data[len(data) // 2] ^= 0xFF
        site.files[url] = bytes(data)
        official = ubuntu_verifier(site).package(NOBLE)
        assert not official.found, target
        expected = "signature failed" if target == "InRelease" else "doesn't match the signed list"
        assert expected in official.reason, (target, official.reason)


@needs_gpgv
def test_attack_another_suites_signed_list_served_in_its_place(pinned):
    """8: a genuine signed list, but for another suite (mix and match)."""
    site = Site()
    site.ubuntu(
        pinned,
        ARCHIVE,
        "noble-security",
        [("libpam-modules", NOBLE.version, PAM)],
        inrelease=inrelease_text("noble-proposed", {}),
    )
    official = ubuntu_verifier(site).package(NOBLE)
    assert "not noble-security" in official.reason


@needs_gpgv
def test_attack_text_around_the_signed_block_is_never_used(pinned):
    site = Site()
    site.ubuntu(pinned, ARCHIVE, "noble-security", [("libpam-modules", NOBLE.version, PAM)])
    url = f"{ARCHIVE}/dists/noble-security/InRelease"
    genuine = site.files[url]
    site.files[url] = genuine + b"SHA256:\n " + b"0" * 64 + b" 1 main/binary-amd64/Packages.xz\n"
    signed, _ = gpg.verify_clearsigned(site.files[url], deb.KEYS)
    assert b"0" * 64 not in signed
    with pytest.raises(gpg.SignatureError, match="doesn't start"):
        gpg.verify_clearsigned(b"Suite: x\n" + genuine, deb.KEYS)
    with pytest.raises(gpg.SignatureError, match="more than one"):
        gpg.verify_clearsigned(genuine + genuine, deb.KEYS)


@needs_gpgv
def test_attack_a_second_signature_by_an_unknown_key_fails_it(pinned):
    text = inrelease_text("noble-security", {})
    both = pinned._gpg(
        "--local-user",
        pinned.fpr["good"],
        "--local-user",
        pinned.fpr["other"],
        "--clearsign",
        data=text,
    )
    with pytest.raises(gpg.SignatureError):
        gpg.verify_clearsigned(both, deb.KEYS)


def test_attack_hostile_package_contents(monkeypatch):
    """10: paths that climb out, links, and endless data."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        info = tarfile.TarInfo("./../../etc/shadow")
        info.size = 1
        tar.addfile(info, io.BytesIO(b"x"))
    evil = make_ar({"debian-binary": b"2.0\n", "data.tar.zst": zstd.compress(raw.getvalue())})
    with pytest.raises(deb.PackageError, match="climbs out"):
        deb.deb_files(evil)
    linked = deb.deb_files(make_deb({}, links={UNIX: "/etc/shadow"}))
    assert linked[UNIX] == {"link": "/etc/shadow"}
    official = Official(NOBLE, linked)
    assert compare(official, UNIX, sha(b"anything"), {}) == "link"
    monkeypatch.setattr(deb, "MAX_DATA", 1000)
    with pytest.raises(deb.PackageError, match="more than the limit"):
        deb.deb_files(make_deb({UNIX: b"\0" * 100_000}))
    with pytest.raises(deb.PackageError):
        deb.ar_members(b"!<arch>\nshort")


def test_what_a_reader_cant_take_is_refused_or_passed_over_never_an_error():
    """Found by the fuzz harness (fuzz/verify.py); each raised ValueError or
    TypeError, which a lookup reports as "couldn't check it"."""
    digest = "ab" * 32
    # A signed list's sizes: digits int() doesn't take, and more digits than it reads.
    signed = (
        inrelease_text("noble", {})
        + (
            f" {digest} {chr(0xB2)} main/a\n {digest} {'9' * 5000} main/b\n {digest} 12 main/c\n"
        ).encode()
    )
    assert deb.release_hashes(signed, "noble") == {"main/c": (digest, 12)}
    # Launchpad's answer: a pocket that isn't text.
    item = {"binary_package_version": "1", "date_published": "2026-07-23T18:36:44+00:00"}
    now = datetime(2026, 11, 21, tzinfo=UTC)
    assert deb.copy_time(dict(item, pocket=["Updates"]), "1", now) is None
    assert deb.copy_time(dict(item, pocket={}), "1", now) is None
    # A vault's listing: a minor release of 5,000 digits.
    site = Site()
    site.files["https://vault.almalinux.org/"] = (
        b'<a href="9.' + b"9" * 5000 + b'/"> <a href="9.8/"> <a href="9.10/">'
    )
    lookup = rpm.Rpm(site)
    assert lookup._vault_minors(lookup.systems["almalinux"], "9") == ["9.10", "9.8"]

    # A .deb's data archive with what dpkg-deb never writes, and Python's
    # tarfile reads whole before a caller sees the member: refused where
    # tarfile is about to read it. A sparse file, in each way tar has of
    # writing one (its map not numbers, its size a million million bytes or
    # negative: each was an error, memory filled with zeros, or hours).
    def data(build=None, raw: bytes | None = None, **options) -> bytes:
        if raw is None:
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT, **options) as tar:
                build(tar)
            raw = out.getvalue()
        return make_ar({"debian-binary": b"2.0\n", "data.tar": raw})

    def sparse(**records):
        def build(tar):
            info = tarfile.TarInfo("./etc/x")
            info.pax_headers = records
            info.size = 1024
            body = b"1\n0\n1\n".ljust(512, b"\0") + b"x".ljust(512, b"\0")
            tar.addfile(info, io.BytesIO(body))

        return data(build)

    def header(kind: bytes, change=None, body: bytes = b"") -> bytes:
        """A tar header of the type, changed, its checksum set right again."""
        info = tarfile.TarInfo("./etc/x")
        info.type, info.size = kind, len(body)
        block = bytearray(info.tobuf(tarfile.GNU_FORMAT))
        if change:
            change(block)
        block[148:156] = b" " * 8
        block[148:156] = b"%06o\0 " % sum(block)
        return bytes(block) + body + b"\0" * (-len(body) % 512)

    def huge(block: bytearray) -> None:
        block[124:136] = b"\x80" + (2**80).to_bytes(11, "big")

    def continued(block: bytearray) -> None:
        block[482] = 1  # "more of the sparse map follows", and nothing does

    for hollow in (
        sparse(**{"GNU.sparse.major": "1", "GNU.sparse.minor": "0"}),
        sparse(
            **{"GNU.sparse.major": "1", "GNU.sparse.minor": "0", "GNU.sparse.realsize": str(10**12)}
        ),  # fmt: skip
        sparse(
            **{
                "GNU.sparse.major": "1",
                "GNU.sparse.minor": "0",
                "GNU.sparse.realsize": "-10000000000000",
            }
        ),  # fmt: skip
        sparse(**{"GNU.sparse.map": "0,1", "GNU.sparse.size": "8000"}),
        sparse(
            **{
                "GNU.sparse.size": "8000",
                "GNU.sparse.numblocks": "1",
                "GNU.sparse.offset": "0",
                "GNU.sparse.numbytes": "1",
            }
        ),  # fmt: skip
        data(raw=header(tarfile.GNUTYPE_SPARSE)),
        data(raw=header(tarfile.GNUTYPE_SPARSE, continued)),
    ):
        with pytest.raises(deb.PackageError, match="a sparse file in the data archive"):
            deb.deb_files(hollow)

    def one_file(tar):
        info = tarfile.TarInfo("./etc/x")
        info.size = 1
        tar.addfile(info, io.BytesIO(b"x"))

    # An archive-wide header: tarfile copies its records into every member.
    with pytest.raises(deb.PackageError, match="an archive-wide header"):
        deb.deb_files(data(one_file, pax_headers={"comment": "x"}))
    # A long name longer than a path may be, or of a size no archive holds;
    # one of exactly a path's length is read on.
    for kind in (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK):
        for change, body in ((None, b"x" * (deb.MAX_TAR_NAME + 1)), (huge, b"")):
            with pytest.raises(deb.PackageError, match="a name longer than a path may be"):
                deb.deb_files(data(raw=header(kind, change, body)))
    exact = header(tarfile.GNUTYPE_LONGNAME, body=b"./" + b"x" * (deb.MAX_TAR_NAME - 3) + b"\0")
    assert len(deb.deb_files(data(raw=exact + header(b"0")))) == 1
    # Extended headers of more than a megabyte in all (19 MiB of them took
    # 580 MiB to read): one too large, or many that are each small.
    record = b"30 comment=" + b"x" * 18 + b"\n"
    full = record * (deb.MAX_TAR_EXTENDED // len(record))
    assert len(full) <= deb.MAX_TAR_EXTENDED < len(full) + len(record)
    for kind in (tarfile.XHDTYPE, tarfile.SOLARIS_XHDTYPE):
        assert len(deb.deb_files(data(raw=header(kind, body=full) + header(b"0")))) == 1
        for over in (
            header(kind, body=full + record) + header(b"0"),
            (header(kind, body=full[: len(record) * 9000]) + header(b"0")) * 5,
        ):
            with pytest.raises(deb.PackageError, match="more extended headers than the limit"):
                deb.deb_files(data(raw=over))

    def sized(text: bytes):
        def change(block: bytearray) -> None:
            block[124:136] = text

        return change

    # A size with a minus sign, in the header or in an extended header's
    # record; and a sparse file given by its size alone.
    for broken, why in (
        (header(b"0") + header(b"0", sized(b"-0000002000\0")), "negative size|doesn't read"),
        (header(tarfile.XHDTYPE, body=b"14 size=-1536\n") + header(b"0"), "negative size|ends at"),
        (header(tarfile.XHDTYPE, body=b"25 GNU.sparse.realsize=0\n") + header(b"0"), "a sparse"),
    ):
        with pytest.raises(deb.PackageError, match=why):
            deb.deb_files(data(raw=header(b"0") + broken + header(b"0")))
    # A header that doesn't read, after one that does: tarfile stops there
    # without a word, and what follows would go unlisted.
    with pytest.raises(deb.PackageError, match="ends at a header that doesn't read"):
        deb.deb_files(data(raw=header(b"0") + b"\xff" * 512 + header(b"0")))
    # A file that says it is larger than its archive, by an extended
    # header's size record.
    large = header(tarfile.XHDTYPE, body=b"20 size=9000000000\n") + header(b"0")
    # (Refused by tarfile's own check of where the file would end, on the
    # Pythons of today; by the sum of sizes on one without that check.)
    with pytest.raises(deb.PackageError, match="larger than the data archive|ends at a header"):
        deb.deb_files(data(raw=header(b"0") + large + b"\0" * 1024))
    # tarfile's own OverflowError: a member of a kind it doesn't know, of a
    # size no archive holds.
    with pytest.raises(deb.PackageError, match="the data archive doesn't read"):
        deb.deb_files(data(raw=header(b"Z", huge)))
    # A long run of long-name headers, which tarfile reads by calling itself.
    with pytest.raises(deb.PackageError, match="nested too deeply"):
        deb.deb_files(data(raw=header(tarfile.GNUTYPE_LONGNAME, body=b"x\0") * 2000))

    # What real builders write is read as before: a long name (GNU, as
    # dpkg-deb writes it, and pax), a long link, a hard link.
    def ordinary(tar):
        deep = "./usr/share/" + "d" * 90 + "/" + "f" * 90
        for name in ("./etc/x", deep):
            info = tarfile.TarInfo(name)
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
        link = tarfile.TarInfo(deep + "-link")
        link.type, link.linkname = tarfile.SYMTYPE, deep
        tar.addfile(link)
        hard = tarfile.TarInfo("./etc/y")
        hard.type, hard.linkname = tarfile.LNKTYPE, "./etc/x"
        tar.addfile(hard)

    for kind in (tarfile.GNU_FORMAT, tarfile.PAX_FORMAT):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w", format=kind) as tar:
            ordinary(tar)
        found = deb.deb_files(data(raw=out.getvalue()))
        assert len(found) == 4 and found["/etc/y"] == found["/etc/x"]


def test_a_python_whose_tarfile_reads_another_way_reads_no_deb(monkeypatch):
    """The refusals of sparse files, archive-wide headers and oversized
    headers hang on methods of tarfile's that aren't its public interface.
    The reader tries each on a small archive of its own before it reads a
    package: on a Python that has renamed any one, every .deb is refused,
    as the machine's trouble and not the package's, and says why."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.GNU_FORMAT) as tar:
        info = tarfile.TarInfo("./etc/x")
        info.size = 1
        tar.addfile(info, io.BytesIO(b"x"))
    package = make_ar({"debian-binary": b"2.0\n", "data.tar": out.getvalue()})
    monkeypatch.setattr(deb, "_STRICT", [])
    assert list(deb.deb_files(package)) == ["/etc/x"] and deb._STRICT == [True]
    for name in deb.HOOKS:
        assert callable(getattr(tarfile.TarInfo, name)), name
        with monkeypatch.context() as patch:
            patch.setattr(deb, "_STRICT", [])
            patch.delattr(deb._Member, name)  # as if tarfile now called another
            with pytest.raises(deb.PackageError, match="reads tar archives another") as caught:
                deb.deb_files(package)
            assert caught.value.transient, name
    # Each limit is tried too: with either one gone, the answer is the same.
    for limit in ("MAX_TAR_NAME", "MAX_TAR_EXTENDED"):
        real = deb._Member._proc_member

        def lax(self, tar, limit=limit, real=real):
            with monkeypatch.context() as inner:
                inner.setattr(deb, limit, 2**40)
                return real(self, tar)

        with monkeypatch.context() as patch:
            patch.setattr(deb, "_STRICT", [])
            patch.setattr(deb._Member, "_proc_member", lax)
            with pytest.raises(deb.PackageError, match="reads tar archives another"):
                deb.deb_files(package)
    # Trouble of the moment is no answer: it comes through, and nothing is kept.
    with monkeypatch.context() as patch:
        patch.setattr(deb, "_STRICT", [])

        def no_memory(body):
            raise MemoryError

        patch.setattr(deb, "_tar", no_memory)
        with pytest.raises(MemoryError):
            deb.deb_files(package)
        assert deb._STRICT == []
    assert list(deb.deb_files(package)) == ["/etc/x"]


# --- Older versions: dated copies, chosen with Launchpad's dates --------------------------


def launchpad_answer(version, pocket, published, superseded=None):
    return json.dumps(
        {
            "entries": [
                {
                    "binary_package_version": version,
                    "pocket": pocket,
                    "status": "Superseded",
                    "date_published": published,
                    "date_superseded": superseded,
                }
            ]
        }
    ).encode()


@needs_gpgv
def test_a_version_that_dropped_off_is_found_in_a_dated_copy(pinned):
    site = Site()
    old = Lookup("ubuntu", "24.04", "libpam-modules", "1.5.3-5ubuntu5.6", "amd64")
    site.ubuntu(pinned, ARCHIVE, "noble-updates", [("libpam-modules", NOBLE.version, PAM)])
    copy = f"{SNAP}/20260827T200300Z"
    site.ubuntu(pinned, copy, "noble-updates", [("libpam-modules", old.version, PAM)])
    answer = launchpad_answer(
        old.version, "Updates", "2026-07-23T18:36:44+00:00", "2026-08-27T20:04:00+00:00"
    )
    site.files[next_launchpad_url(old)] = answer
    verifier = ubuntu_verifier(site, ubuntu_snapshot=SNAP, launchpad=LP)
    official = verifier.package(old)
    assert official.found, official.reason
    assert official.source.startswith(copy)


def next_launchpad_url(lookup):
    import urllib.parse

    query = urllib.parse.urlencode(
        {
            "ws.op": "getPublishedBinaries",
            "binary_name": lookup.package,
            "exact_match": "true",
            "version": lookup.version,
            "distro_arch_series": f"{LP}/ubuntu/noble/{lookup.arch}",
            "ws.size": "50",
        }
    )
    return f"{LP}/ubuntu/+archive/primary?{query}"


def test_which_dated_copy():
    now = datetime(2026, 11, 21, tzinfo=UTC)
    item = {
        "binary_package_version": "1",
        "pocket": "Updates",
        "date_published": "2026-07-23T18:36:44+00:00",
        "date_superseded": "2026-08-27T20:05:00+00:00",
    }
    assert deb.copy_time(item, "1", now) == datetime(2026, 8, 27, 20, 4, tzinfo=UTC)
    assert deb.copy_time(dict(item, date_superseded=None), "1", now) == datetime(
        2026, 11, 20, 23, 59, tzinfo=UTC
    )
    assert deb.copy_time(dict(item, pocket="Proposed"), "1", now) is None
    assert deb.copy_time(item, "2", now) is None
    old = dict(item, date_published="2022-01-01T00:00:00", date_superseded="2022-06-01T00:00:00")
    assert deb.copy_time(old, "1", now) is None  # before the copies start
    brief = dict(item, date_superseded="2026-07-23T18:37:00+00:00")
    assert deb.copy_time(brief, "1", now) is None


@needs_gpgv
def test_launchpad_lying_only_leads_nowhere(pinned):
    """Launchpad's answer only picks a date: a copy without the version finds nothing."""
    site = Site()
    old = Lookup("ubuntu", "24.04", "libpam-modules", "1.5.3-5ubuntu5.6", "amd64")
    site.ubuntu(
        pinned,
        f"{SNAP}/20260827T200300Z",
        "noble-updates",
        [("libpam-modules", NOBLE.version, PAM)],
    )
    site.files[next_launchpad_url(old)] = launchpad_answer(
        old.version, "Updates", "2026-07-23T18:36:44+00:00", "2026-08-27T20:04:00+00:00"
    )
    official = ubuntu_verifier(site, ubuntu_snapshot=SNAP, launchpad=LP).package(old)
    assert not official.found
    site.files[next_launchpad_url(old)] = b"<html>not json"
    assert not ubuntu_verifier(site, ubuntu_snapshot=SNAP, launchpad=LP).package(old).found


# === Rocky Linux and AlmaLinux ==========================================================


@needs_gpgv
def test_rocky_header_by_range_request(pinned):
    site = Site()
    site.files[ROCKY_URL + "pam-1.5.1-29.el9.x86_64.rpm"] = make_rpm(pinned)
    official = Verifier(None, fetcher=site).package(ROCKY)
    assert official.found, official.reason
    assert compare(official, RPM_UNIX, sha(UNIX_BYTES), {}) == "matched"
    assert compare(official, RPM_UNIX, sha(TROJAN), {}) == "differs"


@needs_gpgv
def test_a_header_longer_than_the_first_fetch_is_fetched_again(pinned):
    site = Site()
    site.files[ROCKY_URL + "pam-1.5.1-29.el9.x86_64.rpm"] = make_rpm(pinned, pad=300_000)
    official = Verifier(None, fetcher=site).package(ROCKY)
    assert official.found, official.reason
    assert site.asked.count(ROCKY_URL + "pam-1.5.1-29.el9.x86_64.rpm") == 2


@needs_gpgv
def test_vault_minor_named_by_the_release_is_tried_first(pinned):
    site = Site()
    lookup = Lookup("almalinux", "9", "pam", "1.5.1-28.el9_8.1", "x86_64")
    site.files["https://vault.almalinux.org/"] = b'<a href="9.7/"> <a href="9.8/"> <a href="9.9/">'
    url = (
        "https://vault.almalinux.org/9.8/BaseOS/x86_64/os/Packages/pam-1.5.1-28.el9_8.1.x86_64.rpm"
    )
    site.files[url] = make_rpm(pinned, release="28.el9_8.1")
    official = Verifier(None, fetcher=site).package(lookup)
    assert official.found, official.reason
    assert not any("/9.9/" in u for u in site.asked)


@needs_gpgv
def test_rpm_attacks(pinned):
    def check(lookup, data):
        site = Site()
        url = ROCKY_URL + "pam-1.5.1-29.el9.x86_64.rpm"
        site.files[url] = data
        return Verifier(None, fetcher=site).package(lookup)

    # Another version's genuine header served under this name.
    assert "header is for" in check(ROCKY, make_rpm(pinned, release="28.el9")).reason
    # Signed by a key that isn't the vendor's.
    assert "signature" in check(ROCKY, make_rpm(pinned, key="other")).reason
    # A header changed after signing.
    data = bytearray(make_rpm(pinned))
    at = data.index(sha(UNIX_BYTES).encode())
    data[at : at + 4] = b"0000"
    assert "signature" in check(ROCKY, bytes(data)).reason
    # MD5 file digests aren't accepted.
    assert "SHA-256" in check(ROCKY, make_rpm(pinned, algo=1)).reason
    # Truncated, and not an rpm.
    assert not check(ROCKY, make_rpm(pinned)[:200]).found
    assert not check(ROCKY, b"<html>").found
    # A name that would make an odd address.
    odd = Lookup("rocky", "9", "pam/../../x", "1-1", "x86_64")
    assert "odd" in Verifier(None, fetcher=Site()).package(odd).reason


def test_header_parser_refuses_out_of_range_tags():
    bad = (
        b"\x8e\xad\xe8\x01\0\0\0\0"
        + struct.pack(">II", 1, 4)
        + struct.pack(">IIII", rpm.NAME, 6, 100, 1)
        + b"pam\0"
    )
    with pytest.raises(rpm.PackageError):
        rpm.Header(bad, 0).one(rpm.NAME)
    unterminated = (
        b"\x8e\xad\xe8\x01\0\0\0\0"
        + struct.pack(">II", 1, 3)
        + struct.pack(">IIII", rpm.NAME, 6, 0, 1)
        + b"pam"
    )
    with pytest.raises(rpm.PackageError, match="runs past"):
        rpm.Header(unterminated, 0).one(rpm.NAME)


# === The Verifier's own behaviour =======================================================


@needs_gpgv
def test_results_are_cached_and_a_damaged_cache_is_ignored(pinned, tmp_path):
    site = Site()
    site.files[ROCKY_URL + "pam-1.5.1-29.el9.x86_64.rpm"] = make_rpm(pinned)
    first = Verifier(tmp_path, fetcher=site).package(ROCKY)
    assert first.found and not first.cached
    site.files.clear()
    again = Verifier(tmp_path, fetcher=site).package(ROCKY)
    assert again.cached and again.files == first.files
    (entry,) = tmp_path.glob("*.json")
    good = json.loads(entry.read_text())
    entry.write_text(json.dumps(dict(good, files="x")))
    assert not Verifier(tmp_path, fetcher=site).package(ROCKY).found
    entry.write_text(json.dumps(dict(good, signer=pinned.fpr["other"])))
    assert not Verifier(tmp_path, fetcher=site).package(ROCKY).found  # not pinned for Rocky 9
    entry.write_text(json.dumps(good))
    tmp_path.chmod(0o770)  # others could write it: not believed
    try:
        assert not Verifier(tmp_path, fetcher=site).package(ROCKY).found
    finally:
        tmp_path.chmod(0o700)


@needs_gpgv
def test_a_package_not_found_is_not_asked_about_again_for_a_day(pinned, tmp_path, monkeypatch):
    site = Site()
    site.files["https://dl.rockylinux.org/vault/rocky/"] = b'<a href="9.5/">'
    Verifier(tmp_path, fetcher=site).package(ROCKY)
    assert not list(tmp_path.glob("*.json"))  # no result: only a marker that it wasn't there
    assert len(list(tmp_path.glob("*.missing"))) == 1
    asked = len(site.asked)
    again = Verifier(tmp_path, fetcher=site).package(ROCKY)
    assert not again.found and again.cached and len(site.asked) == asked
    assert again.unlisted == "package"  # #224: kept with the marker (the vaults were asked)
    # A marker made before #224 doesn't say why: asked again, not believed as "listed".
    marker = next(tmp_path.glob("*.missing"))
    data = json.loads(marker.read_text())
    del data["unlisted"]
    marker.write_text(json.dumps(data))
    Verifier(tmp_path, fetcher=site).package(ROCKY)
    assert len(site.asked) > asked
    asked = len(site.asked)
    import checker.verify as verify

    monkeypatch.setattr(verify, "MISSING_FOR", -1)  # a day later
    Verifier(tmp_path, fetcher=site).package(ROCKY)
    assert len(site.asked) > asked
    # A failure on this machine's side is never remembered.
    site.down = True
    (next(tmp_path.glob("*.missing"))).unlink()
    Verifier(tmp_path, fetcher=site).package(ROCKY)
    assert not list(tmp_path.glob("*.missing"))


@needs_gpgv
def test_launchpad_isn_t_asked_about_a_package_ubuntu_doesn_t_have(pinned):
    site = Site()
    site.ubuntu(pinned, ARCHIVE, "noble-updates", [("libpam-modules", NOBLE.version, PAM)])
    vendor = Lookup("ubuntu", "24.04", "duo-unix", "2.0.3", "amd64")
    official = ubuntu_verifier(site, ubuntu_snapshot=SNAP, launchpad=LP).package(vendor)
    assert "isn't one of Ubuntu's packages" in official.reason
    assert official.unlisted == "package"  # #224: a module credited to it is reported
    assert not any(u.startswith(LP) or u.startswith(SNAP) for u in site.asked)


def test_reasons_when_it_cant_check(monkeypatch):
    monkeypatch.setattr(gpg, "gpgv_path", lambda: "/usr/bin/gpgv")
    site = Site()
    site.down = True
    assert "couldn't download" in Verifier(None, fetcher=site).package(ROCKY).reason
    rhel = Lookup("rhel", "9", "pam", "1.5.1-29.el9", "x86_64")
    assert "subscription" in Verifier(None, fetcher=site).package(rhel).reason
    arm = Lookup("ubuntu", "24.04", "libpam-modules", "1", "arm64")
    assert "isn't covered yet" in Verifier(None, fetcher=site).package(arm).reason
    assert (
        "isn't covered"
        in Verifier(None, fetcher=site).package(Lookup("debian", "12", "x", "1", "amd64")).reason
    )
    monkeypatch.setattr(gpg, "gpgv_path", lambda: None)
    assert "gpgv isn't installed" in Verifier(None, fetcher=site).package(ROCKY).reason


def test_compare_needs_a_found_package():
    with pytest.raises(ValueError):
        compare(Official(ROCKY, reason="x"), RPM_UNIX, "", {})


# === Downloads ==========================================================================


class _Handler(BaseHTTPRequestHandler):
    body = b"0123456789" * 1000
    seen: list[dict] = []

    def do_GET(self):  # noqa: N802 - the http.server interface
        type(self).seen.append(dict(self.headers))
        if self.path == "/missing":
            self.send_error(404)
            return
        if self.path == "/broken":
            self.send_error(500)
            return
        self.send_response(200)  # Range is ignored on purpose
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *args):
        pass


@pytest.fixture
def web():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def test_fetcher(web):
    fetcher = HttpFetcher(deadline=10)
    assert fetcher.get(f"{web}/file", 100_000) == _Handler.body
    assert _Handler.seen[-1]["User-Agent"].startswith("compromise-checker/")
    assert fetcher.get(f"{web}/file", 100_000, first=25) == _Handler.body[:25]
    assert _Handler.seen[-1]["Range"] == "bytes=0-24"
    assert fetcher.get(f"{web}/missing", 100) is None
    with pytest.raises(FetchError, match="larger than") as large:
        fetcher.get(f"{web}/file", 100)
    assert large.value.too_large and not large.value.redirected
    with pytest.raises(FetchError, match="500"):
        fetcher.get(f"{web}/broken", 100)
    with pytest.raises(FetchError, match="not a web address"):
        fetcher.get("file:///etc/passwd", 100)
    with pytest.raises(FetchError, match="out of time"):
        HttpFetcher(deadline=0).get(f"{web}/file", 100)


# === From the PR #210 reviews ===========================================================


@needs_gpgv
def test_rpm_ghost_files_are_skipped_not_refused(pinned):
    """%ghost files (sssd-client's, say) have no digest: listed, not shipped."""
    site = Site()
    url = ROCKY_URL.replace("/p/", "/s/") + "sssd-client-2.9.9-3.el9.x86_64.rpm"
    pam_sss = "/usr/lib64/security/pam_sss.so"
    site.files[url] = make_rpm(
        pinned,
        name="sssd-client",
        version="2.9.9",
        release="3.el9",
        files={pam_sss: b"sss"},
        ghosts=("/etc/cifs-utils/idmap-plugin",),
    )
    official = Verifier(None, fetcher=site).package(
        Lookup("rocky", "9", "sssd-client", "2.9.9-3.el9", "x86_64")
    )
    assert official.found, official.reason
    assert official.files["/etc/cifs-utils/idmap-plugin"] == {"ghost": True}  # kept as such
    assert compare(official, pam_sss, sha(b"sss"), {}) == "matched"


@needs_gpgv
def test_rpm_epoch_noarch_and_appstream(pinned):
    site = Site()
    appstream = "https://dl.rockylinux.org/pub/rocky/9/AppStream/x86_64/os/Packages/s/"
    site.files[appstream + "shadow-utils-4.9-17.el9.noarch.rpm"] = make_rpm(
        pinned, name="shadow-utils", version="4.9", release="17.el9", arch="noarch", epoch=2
    )
    verifier = Verifier(None, fetcher=site)
    good = Lookup("rocky", "9", "shadow-utils", "2:4.9-17.el9", "noarch")
    assert verifier.package(good).found
    wrong_epoch = Lookup("rocky", "9", "shadow-utils", "1:4.9-17.el9", "noarch")
    assert "header is for" in verifier.package(wrong_epoch).reason
    no_epoch = Lookup("rocky", "9", "shadow-utils", "4.9-17.el9", "noarch")
    assert "header is for" in verifier.package(no_epoch).reason


def test_rpm_with_no_files_needs_no_digest_algorithm():
    empty = header([(rpm.NAME, 6, strs("filesystem-meta"), 1)])
    assert rpm.header_files(rpm.Header(empty, 0)) == {}


def test_a_mirror_setting_changes_addresses_never_keys():
    chosen = rpm.Rpm(Site(), {"rocky": {"keys": {"9": ("almalinux-9",)}, "current": "https://m/"}})
    assert chosen.systems["rocky"]["keys"] == rpm.SYSTEMS["rocky"]["keys"]
    assert chosen.systems["rocky"]["current"] == "https://m/"


@needs_gpgv
def test_ubuntu_all_arch_universe_and_by_hash(pinned):
    site = Site()
    site.ubuntu(pinned, ARCHIVE, "noble-updates", [("other", "1", {"/x": b"x"})])
    site.ubuntu(
        pinned, ARCHIVE, "noble", [("libpam-runtime", "1.5.3-5ubuntu5", {"/usr/x": b"r"}, "all")]
    )
    lookup = Lookup("ubuntu", "24.04", "libpam-runtime", "1.5.3-5ubuntu5", "all")
    official = ubuntu_verifier(site).package(lookup)
    assert official.found, official.reason
    # universe, only after main everywhere
    site2 = Site()
    site2.ubuntu(
        pinned,
        ARCHIVE,
        "noble-security",
        [("libpam-yubico", "2.27", {"/y": b"y"})],
        component="universe",
    )
    official = ubuntu_verifier(site2).package(
        Lookup("ubuntu", "24.04", "libpam-yubico", "2.27", "amd64")
    )
    assert official.found, official.reason
    asked = [u for u in site2.asked if u.endswith("InRelease")]
    assert len(asked) == 3  # each suite's list fetched once, for both components
    # the by-hash name is tried first
    digest = sha(site.files[f"{ARCHIVE}/dists/noble/main/binary-amd64/Packages.xz"])
    by_hash = f"{ARCHIVE}/dists/noble/main/binary-amd64/by-hash/SHA256/{digest}"
    assert by_hash in site.asked


@needs_gpgv
def test_a_list_that_fails_is_skipped_and_named_in_the_reason(pinned):
    site = Site()
    site.ubuntu(pinned, ARCHIVE, "noble-security", [("other", "1", {"/x": b"x"})], key="other")
    site.ubuntu(pinned, ARCHIVE, "noble-updates", [("libpam-modules", NOBLE.version, PAM)])
    assert ubuntu_verifier(site).package(NOBLE).found
    del site.files[f"{ARCHIVE}/dists/noble-updates/InRelease"]
    official = ubuntu_verifier(site).package(NOBLE)
    assert not official.found and "noble-security/InRelease" in official.reason


def test_deb_hardlinks_gzip_and_trailing_data():
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        info = tarfile.TarInfo("./usr/a")
        info.size = 1
        tar.addfile(info, io.BytesIO(b"a"))
        link = tarfile.TarInfo("./usr/b")
        link.type, link.linkname = tarfile.LNKTYPE, "./usr/a"
        tar.addfile(link)
    import gzip

    files = deb.deb_files(
        make_ar({"debian-binary": b"2.0\n", "data.tar.gz": gzip.compress(raw.getvalue())})
    )
    assert files["/usr/b"] == files["/usr/a"] == {"sha256": sha(b"a"), "mode": "0644"}
    # Streams one after another, and zero padding (Ubuntu's release lists): all unpacked.
    twice = zstd.compress(b"one ") + zstd.compress(b"two")
    assert deb.decompress(twice, "x.zst", 10**6) == b"one two"
    padded = lzma.compress(b"list") + lzma.compress(b" more") + b"\0" * 8
    assert deb.decompress(padded, "Packages.xz", 10**6) == b"list more"
    with pytest.raises(deb.PackageError, match="doesn't unpack"):
        deb.decompress(lzma.compress(b"list") + b"junk after it", "Packages.xz", 10**6)
    # Fewer bytes than an xz stream's first six: refused as a stream cut short.
    with pytest.raises(deb.PackageError, match="is cut short"):
        deb.decompress(lzma.compress(b"list") + b"junk", "Packages.xz", 10**6)
    with pytest.raises(deb.PackageError, match="more than the limit"):
        deb.decompress(twice, "x.zst", 5)  # the cap counts every stream
    import gzip

    exact = gzip.compress(b"a" * 10) + gzip.compress(b"b" * 1000)
    with pytest.raises(deb.PackageError, match="more than the limit"):
        deb.decompress(exact, "data.tar.gz", 10)  # zlib's 0 is no limit: never asked
    with pytest.raises(deb.PackageError, match="cut short"):
        deb.decompress(lzma.compress(b"list" * 100)[:-8], "Packages.xz", 10**6)
    with pytest.raises(deb.PackageError, match="more streams than the limit"):
        deb.decompress(zstd.compress(b"") * 65, "x.zst", 10**6)


@needs_gpgv
def test_an_oversized_deb_is_refused_before_download(pinned, monkeypatch):
    site = Site()
    site.ubuntu(pinned, ARCHIVE, "noble-security", [("libpam-modules", NOBLE.version, PAM)])
    monkeypatch.setattr(deb, "MAX_DEB", 10)
    official = ubuntu_verifier(site).package(NOBLE)
    assert "larger than the limit" in official.reason
    assert not any(u.endswith(".deb") for u in site.asked)


def test_package_never_raises(monkeypatch, tmp_path):
    monkeypatch.setattr(gpg, "gpgv_path", lambda: "/usr/bin/gpgv")
    verifier = Verifier(None, fetcher=Site())

    def boom(*args):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(verifier.rpm, "files", boom)
    assert "couldn't check it: RuntimeError" in verifier.package(ROCKY).reason
    # Launchpad's odd answers are only hints that lead nowhere
    item = {
        "binary_package_version": "1",
        "pocket": "Updates",
        "date_published": "0001-01-01T00:00:00",
        "date_superseded": "0001-01-01T00:00:00",
    }
    assert deb.copy_time(item, "1", datetime(2026, 1, 1, tzinfo=UTC)) is None
    site = Site()
    site.files[next_launchpad_url(Lookup("ubuntu", "24.04", "p", "1", "amd64"))] = (
        b"[" * 100_000 + b"]" * 100_000
    )
    found = Ubuntu_copies(site)
    assert found == []
    # gpgv that can't be run
    monkeypatch.setattr(gpg, "gpgv_path", lambda: str(tmp_path / "no-gpgv"))
    with pytest.raises(gpg.SignatureError, match="couldn't be run"):
        gpg.verify_detached(b"x", b"y", ("rocky-9",))
    # a cache folder that can't be read
    locked = tmp_path / "locked"
    locked.mkdir(mode=0o700)
    (locked / "x").write_text("x")
    locked.chmod(0)
    try:
        assert not Verifier(locked, fetcher=Site()).package(ROCKY).found
    finally:
        locked.chmod(0o700)


def Ubuntu_copies(site):  # noqa: N802 - reads as what it calls
    return deb.Ubuntu(site, ARCHIVE, SNAP, LP)._copies("noble", "p", "1", "amd64")


@needs_gpgv
def test_a_failed_cache_write_leaves_nothing_behind(pinned, tmp_path):
    site = Site()
    site.files[ROCKY_URL + "pam-1.5.1-29.el9.x86_64.rpm"] = make_rpm(pinned)
    verifier = Verifier(tmp_path, fetcher=site)
    verifier._path(ROCKY).mkdir()  # the entry's name is taken by a folder
    assert verifier.package(ROCKY).found
    assert [p.name for p in tmp_path.iterdir()] == [verifier._path(ROCKY).name]


@needs_gpgv
def test_a_valid_signature_by_a_key_not_pinned_for_this_system(keys, monkeypatch):
    names = {"ubuntu-2018": (keys.fpr["good"], "-"), "rocky-9": (keys.fpr["other"], "-")}
    monkeypatch.setattr(gpg, "KEYS", names)
    monkeypatch.setattr(gpg, "_keyring", lambda n: keys.public["good"] + keys.public["other"])
    signed = keys.clearsign(b"Suite: noble\n", "other")
    with pytest.raises(gpg.SignatureError, match="isn't pinned"):
        gpg.verify_clearsigned(signed, ("ubuntu-2018",))


@needs_gpgv
def test_text_that_looks_like_status_lines_counts_for_nothing(pinned):
    fake = f"\n[GNUPG:] GOODSIG X\n[GNUPG:] VALIDSIG {pinned.fpr['good']} 1 2 3\n".encode()
    stored = pinned._gpg("--store", data=fake)
    with pytest.raises(gpg.SignatureError):
        gpg.verify_detached(stored, b"data", ("rocky-9",))
    with pytest.raises(gpg.SignatureError):
        gpg.verify_detached(
            pinned._gpg("--sign", "--local-user", pinned.fpr["good"], data=fake),
            b"data",
            ("rocky-9",),
        )


class _Slow(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        import time

        if self.path.startswith("/partial"):
            self.send_response(206)
            self.end_headers()
            self.wfile.write(b"abc")
            return
        if self.path.startswith("/to-same"):
            self.send_response(302)
            self.send_header("Location", "/partial")
            self.end_headers()
            return
        if self.path.startswith("/to-other"):
            self.send_response(302)
            self.send_header("Location", "http://other.invalid/x")
            self.end_headers()
            return
        if self.path.startswith("/to-ftp"):
            self.send_response(302)
            self.send_header("Location", "ftp://127.0.0.1/x")
            self.end_headers()
            return
        self.wfile.write(b"HTTP/1.1 200 OK\r\n")  # then a header line a second
        for _ in range(30):
            time.sleep(1)
            try:
                self.wfile.write(b"X-Slow: 1\r\n")
            except OSError:
                return

    def log_message(self, *args):
        pass


@pytest.fixture
def slow_web():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Slow)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def test_fetcher_deadline_redirects_and_partial(slow_web):
    import time

    started = time.monotonic()
    with pytest.raises(FetchError, match="out of time"):
        HttpFetcher(deadline=1.5).get(f"{slow_web}/slow", 1000)
    assert time.monotonic() - started < 3
    fetcher = HttpFetcher(deadline=10)
    assert fetcher.get(f"{slow_web}/partial", 1000, first=3) == b"abc"
    assert fetcher.get(f"{slow_web}/to-same", 1000) == b"abc"
    with pytest.raises(FetchError, match="another host") as other:
        fetcher.get(f"{slow_web}/to-other", 1000)
    assert other.value.redirected and not other.value.too_large
    with pytest.raises(FetchError, match="refused a redirect") as ftp:
        fetcher.get(f"{slow_web}/to-ftp", 1000)
    assert ftp.value.redirected


def test_only_failing_to_connect_counts_as_offline(web, slow_web):
    import socket

    with socket.socket() as spare:
        spare.bind(("127.0.0.1", 0))
        port = spare.getsockname()[1]  # closed again: nothing listens there
    with pytest.raises(FetchError) as refused:
        HttpFetcher(deadline=5).get(f"http://127.0.0.1:{port}/x", 100)
    assert refused.value.offline
    with pytest.raises(FetchError) as answered:
        HttpFetcher(deadline=5).get(f"{web}/broken", 100)  # a 500: the server is there
    assert not answered.value.offline
    with pytest.raises(FetchError) as redirected:
        HttpFetcher(deadline=5).get(f"{slow_web}/to-other", 100)
    assert not redirected.value.offline
    with pytest.raises(FetchError) as slow:
        HttpFetcher(deadline=1.5).get(f"{slow_web}/slow", 1000)  # out of the checker's time
    assert not slow.value.offline and not slow.value.starved  # its own time: not first


@pytest.mark.parametrize(
    "error, offline",
    [
        (urllib.error.URLError(ConnectionRefusedError()), True),  # connecting
        (urllib.error.URLError(TimeoutError()), True),  # connecting timed out
        (TimeoutError(), False),  # reached, but the answer was slow
        (ConnectionResetError(), False),  # reached, then dropped
        (urllib.error.URLError("refused a redirect"), False),
    ],
)
def test_offline_is_failing_to_connect_not_a_slow_answer(monkeypatch, error, offline):
    fetcher = HttpFetcher(deadline=5)

    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(fetcher.opener, "open", fail)
    with pytest.raises(FetchError) as raised:
        fetcher.get("http://127.0.0.1:9/x", 100)  # only this machine, in tests
    assert raised.value.offline is offline


def test_the_run_s_clock_counts_time_in_requests_for_all_servers(web, slow_web):
    import time

    from checker.verify.fetch import RunClock

    clock = RunClock(1.5)
    assert HttpFetcher(deadline=10, run=clock).get(f"{web}/file", 100_000) == _Handler.body
    assert 0 < clock.used < 1
    started = time.monotonic()
    with pytest.raises(FetchError, match="out of time"):
        HttpFetcher(deadline=10, run=clock).get(f"{slow_web}/slow", 1000)  # its own 10 s cut
    assert time.monotonic() - started < 3
    assert clock.left() <= 0.05  # the slow request's time counted too
    asked = len(_Handler.seen)
    with pytest.raises(FetchError, match="out of time"):
        HttpFetcher(deadline=10, run=clock).get(f"{web}/file", 100_000)  # the next server
    assert len(_Handler.seen) == asked  # not asked at all
    # Time between requests (analysing, other hosts) isn't counted.
    idle = RunClock(5)
    fetcher = HttpFetcher(deadline=10, run=idle)
    fetcher.get(f"{web}/file", 100_000)
    time.sleep(0.3)
    used = idle.used
    fetcher.get(f"{web}/file", 100_000)
    assert idle.used - used < 0.25 and fetcher.started is None
    with pytest.raises(FetchError, match="verify.seconds_per_run") as cut:
        HttpFetcher(deadline=10, run=clock).get(f"{web}/file", 100_000)  # says which limit
    assert cut.value.starved  # the run's limit: first next run
    # A request under way counts already: its worker stops reading at the run's end.
    busy = HttpFetcher(deadline=60, run=RunClock(10))
    busy.started = time.monotonic() - 4
    assert busy.left() <= 6


@needs_gpgv
def test_an_ubuntu_pro_esm_version_says_so_without_searching():
    site = Site()
    esm = Lookup("ubuntu", "22.04", "libpam-modules", "1.4.0-11ubuntu2.8+esm1", "amd64")
    official = ubuntu_verifier(site).package(esm)
    assert "Ubuntu Pro (ESM)" in official.reason
    assert site.asked == []


# === From PR #213's reviews: the signed lists kept on disk, the clock, the vaults ==========


@needs_gpgv
def test_signed_lists_are_kept_only_once_they_check_out(pinned, tmp_path):
    site = Site()
    site.ubuntu(pinned, ARCHIVE, "noble-security", [("libpam-modules", NOBLE.version, PAM)])
    url = f"{ARCHIVE}/dists/noble-security/InRelease"
    genuine = site.files[url]
    site.files[url] = b"<html>captive portal</html>"
    lists = tmp_path / "lists"
    first = Verifier(None, fetcher=site, ubuntu_archive=ARCHIVE, ubuntu_snapshot=None,
                     launchpad=None, lists_dir=lists).package(NOBLE)  # fmt: skip
    assert not first.found
    assert not any(p.name.startswith("inrelease-") for p in lists.glob("*"))  # not kept
    site.files[url] = genuine
    second = Verifier(None, fetcher=site, ubuntu_archive=ARCHIVE, ubuntu_snapshot=None,
                      launchpad=None, lists_dir=lists).package(NOBLE)  # fmt: skip
    assert second.found
    kept = [p for p in lists.glob("inrelease-*")]
    assert len(kept) == 1 and kept[0].read_bytes() == genuine
    # Kept: the next run reads the list (and its index) from disk, checked again.
    site.asked.clear()
    third = Verifier(None, fetcher=site, ubuntu_archive=ARCHIVE, ubuntu_snapshot=None,
                     launchpad=None, lists_dir=lists).package(NOBLE)  # fmt: skip
    assert third.found
    assert not any(u.endswith(("InRelease", "Packages.xz")) or "by-hash" in u for u in site.asked)
    # A kept copy that no longer checks out is dropped and fetched again, once.
    kept[0].write_bytes(b"damaged")
    site.asked.clear()
    fourth = Verifier(None, fetcher=site, ubuntu_archive=ARCHIVE, ubuntu_snapshot=None,
                      launchpad=None, lists_dir=lists).package(NOBLE)  # fmt: skip
    assert fourth.found and site.asked.count(url) == 1
    assert kept[0].read_bytes() == genuine


def test_a_kept_list_is_never_read_through_a_link(tmp_path):
    lists = tmp_path / "lists"
    lists.mkdir()
    (tmp_path / "elsewhere").write_bytes(b"x")
    (lists / "inrelease-x").symlink_to(tmp_path / "elsewhere")
    ubuntu = deb.Ubuntu(Site(), ARCHIVE, SNAP, None, lists_dir=lists)
    assert ubuntu._kept("inrelease-x", None, 100) is None
    (lists / "big").write_bytes(b"x" * 200)
    assert ubuntu._kept("big", None, 100) is None


def test_the_clock_starts_at_the_first_download(web):
    import time

    fetcher = HttpFetcher(deadline=1.0)
    time.sleep(1.2)  # parsing a big bundle, say
    assert fetcher.get(f"{web}/file", 100_000) == _Handler.body


@needs_gpgv
def test_vaults_can_be_left_out(pinned):
    site = Site()
    lookup = Lookup("almalinux", "9", "pam", "1.5.1-28.el9_8.1", "x86_64")
    site.files["https://vault.almalinux.org/"] = b'<a href="9.8/">'
    url = (
        "https://vault.almalinux.org/9.8/BaseOS/x86_64/os/Packages/pam-1.5.1-28.el9_8.1.x86_64.rpm"
    )
    site.files[url] = make_rpm(pinned, release="28.el9_8.1")
    assert not Verifier(None, fetcher=site, vaults=False).package(lookup).found
    assert not any("vault" in u for u in site.asked)


@needs_gpgv
def test_a_vault_listing_that_can_t_be_read_isn_t_no_such_package(pinned, tmp_path):
    # #224: without the listing, the older builds weren't asked: asked again later.
    found = Verifier(tmp_path, fetcher=Site()).package(ROCKY)
    assert not found.found and found.transient and not list(tmp_path.glob("*.missing"))


@needs_gpgv
def test_a_list_that_failed_is_still_a_problem_for_the_next_lookup(pinned):
    # #224: a list that failed once mustn't read later as one without the package.
    site = Site()
    site.ubuntu(pinned, ARCHIVE, "noble", [("libpam-tmpdir", "0.09", PAM)])
    verifier = ubuntu_verifier(site)
    real_get = site.get

    def blip(url, limit, first=None):  # the one suite that has it fails, once
        if url.endswith("/dists/noble/InRelease") and not getattr(site, "blipped", False):
            site.blipped = True
            site.down = True
            try:
                return real_get(url, limit, first)
            finally:
                site.down = False
        return real_get(url, limit, first)

    site.get = blip
    assert verifier.package(Lookup("ubuntu", "24.04", "libpam-tmpdir", "0.09", "amd64")).transient
    # The release is asked again: found
    assert verifier.package(Lookup("ubuntu", "24.04", "libpam-tmpdir", "0.09", "amd64")).found
    # A list whose contents don't match its signed hash: a problem every time.
    broken = Site()
    broken.ubuntu(pinned, ARCHIVE, "noble", [("libpam-tmpdir", "0.09", PAM)])
    for url in list(broken.files):
        if url.endswith("Packages.xz"):
            broken.files[url] = b"not the signed list"
    verifier = ubuntu_verifier(broken)
    for _ in range(2):
        found = verifier.package(Lookup("ubuntu", "24.04", "libpam-tmpdir", "0.09", "amd64"))
        assert not found.found and found.unlisted != "package", found.reason


def test_a_file_s_mode_is_compared_once_its_content_matches():
    from checker.verify import Lookup, Official, compare_mode

    look = Lookup("rocky", "9", "systemd", "252-1.el9", "x86_64")
    official = Official(look, {"/etc/rc.d/rc.local": {"sha256": "a" * 64, "mode": "0644"}})
    assert compare_mode(official, "/etc/rc.d/rc.local", "a" * 64, "0644", {}) == "matched"
    assert compare_mode(official, "/etc/rc.d/rc.local", "a" * 64, "0755", {}) == "mode_differs"
    # Another content, or no mode to compare: nothing said about the mode.
    assert compare_mode(official, "/etc/rc.d/rc.local", "b" * 64, "0644", {}) is None
    assert compare_mode(official, "/etc/rc.d/rc.local", "a" * 64, None, {}) is None
    old = Official(look, {"/etc/rc.d/rc.local": {"sha256": "a" * 64}})  # an older result
    assert compare_mode(old, "/etc/rc.d/rc.local", "a" * 64, "0644", {}) is None


# --- A whole rpm's files (authselect's templates, #250's P.5) -----------------------------

TEMPLATES = "/usr/share/authselect/default/sssd/"


def cpio(entries: list[tuple[str, int, bytes]]) -> bytes:
    """A "new ASCII" (070701) cpio archive, as rpm writes its payload."""
    out = b""
    for name, mode, body in [*entries, ("TRAILER!!!", 0, b"")]:
        raw = name.encode() + b"\0"
        fields = [0, mode, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(raw), 0]
        out += b"070701" + b"".join(b"%08X" % f for f in fields) + raw
        out += b"\0" * ((4 - len(out) % 4) % 4) + body
        out += b"\0" * ((4 - len(out) % 4) % 4)
    return out


def whole_rpm(files: dict[str, bytes], listed: dict[str, bytes] | None = None, payload=None,
              digest=None) -> bytes:  # fmt: skip
    """An unsigned rpm whose header lists `listed` (default: `files`) and whose payload is
    `files` in cpio, zstd-compressed; `digest` the header's payload SHA-256."""
    listed = dict(files if listed is None else listed)
    paths = sorted(listed)
    dirs = sorted({p.rsplit("/", 1)[0] + "/" for p in paths})
    if payload is None:
        payload = zstd.compress(cpio([("." + p, 0o100644, b) for p, b in files.items()]))
    main = header([
        (rpm.FILEMODES, 3, struct.pack(f">{len(paths)}H", *[0o100644] * len(paths)), len(paths)),
        (rpm.FILEDIGESTS, 8, strs(*[sha(listed[p]) for p in paths]), len(paths)),
        (rpm.FILEFLAGS, 4, struct.pack(f">{len(paths)}I", *[0] * len(paths)), len(paths)),
        (rpm.FILELINKTOS, 8, strs(*[""] * len(paths)), len(paths)),
        (rpm.DIRINDEXES, 4, struct.pack(f">{len(paths)}I",
                                        *[dirs.index(p.rsplit("/", 1)[0] + "/") for p in paths]),
         len(paths)),
        (rpm.BASENAMES, 8, strs(*[p.rsplit("/", 1)[1] for p in paths]), len(paths)),
        (rpm.DIRNAMES, 8, strs(*dirs), len(dirs)),
        (rpm.FILEDIGESTALGO, 4, struct.pack(">I", 8), 1),
        (rpm.PAYLOADFORMAT, 6, strs("cpio"), 1),
        (rpm.PAYLOADCOMPRESSOR, 6, strs("zstd"), 1),
        (rpm.PAYLOADDIGEST, 8, strs(digest or sha(payload)), 1),
        (rpm.PAYLOADDIGESTALGO, 4, struct.pack(">I", 8), 1),
    ])  # fmt: skip
    signature = header([(rpm.SIG_RSA, 7, b"x", 1)])
    body = b"\xed\xab\xee\xdb" + b"\0" * 92 + signature
    body += b"\0" * ((8 - len(body) % 8) % 8)
    return body + main + payload


def test_a_packages_files_are_taken_from_its_payload_each_as_its_header_lists():
    files = {TEMPLATES + "system-auth": b"auth required pam_env.so\n",
             TEMPLATES + "postlogin": b"session optional pam_umask.so\n",
             "/usr/lib64/libauthselect.so.3": b"\x7fELF"}  # fmt: skip
    found = rpm.payload_files(whole_rpm(files), TEMPLATES)
    assert found == {k: v for k, v in files.items() if k.startswith(TEMPLATES)}


def test_a_payload_not_as_the_header_says_is_refused():
    files = {TEMPLATES + "system-auth": b"auth required pam_env.so\n"}
    with pytest.raises(rpm.PackageError, match="isn't the one its signed header names"):
        rpm.payload_files(whole_rpm(files, digest="0" * 64), TEMPLATES)
    # The payload's digest right, a file in it not as the header lists it.
    listed = {TEMPLATES + "system-auth": b"auth required pam_deny.so\n"}
    with pytest.raises(rpm.PackageError, match="isn't as its header lists"):
        rpm.payload_files(whole_rpm(files, listed), TEMPLATES)
    # A file the header doesn't list at all.
    with pytest.raises(rpm.PackageError, match="isn't as its header lists"):
        rpm.payload_files(whole_rpm(files, {TEMPLATES + "other": b"x"}), TEMPLATES)


def test_a_cpio_size_that_isnt_eight_hex_digits_is_refused():
    archive = cpio([("./usr/lib/a", 0o100644, b"abc")])
    bad = archive[:54] + b"-000007C" + archive[62:]  # the size field, negative
    with pytest.raises(rpm.PackageError, match="broken cpio entry"):
        list(rpm._cpio(bad))


def test_a_file_the_header_lists_but_the_payload_lacks_is_refused():
    files = {TEMPLATES + "system-auth": b"auth required pam_env.so\n"}
    listed = dict(files, **{TEMPLATES + "switchable-auth": b"auth required pam_deny.so\n"})
    with pytest.raises(rpm.PackageError, match="lacks a file its header lists"):
        rpm.payload_files(whole_rpm(files, listed), TEMPLATES)


@pytest.mark.parametrize(
    "payload",
    [
        zstd.compress(b"not cpio at all"),
        zstd.compress(cpio([("./usr/share/authselect/default/sssd/x", 0o100644, b"abc")])[:-30]),
        zstd.compress(cpio([("../etc/passwd", 0o100644, b"x")])),
        b"not zstd",
    ],
)
def test_a_broken_payload_is_refused(payload):
    files = {TEMPLATES + "x": b"abc"}
    with pytest.raises(rpm.PackageError):
        rpm.payload_files(whole_rpm(files, payload=payload), TEMPLATES)


def test_verified_contents_are_kept_and_held_to_the_pinned_key(tmp_path):
    cache = tmp_path / "cache"
    lookup = Lookup("rocky", "9.7", "authselect-libs", "1.2.7-1.el9", "x86_64")
    signer = gpg.KEYS["rocky-9"][0]
    verifier = Verifier(cache, fetcher=object())
    calls = []

    def contents(*args):
        calls.append(args)
        return {TEMPLATES + "system-auth": b"auth required pam_env.so\n"}, "url", signer

    verifier.rpm.contents = contents
    gpgv = gpg.gpgv_path
    gpg.gpgv_path = lambda: "/usr/bin/gpgv"
    try:
        first = verifier.contents(lookup, TEMPLATES)
        again = verifier.contents(lookup, TEMPLATES)
    finally:
        gpg.gpgv_path = gpgv
    assert first.files == {TEMPLATES + "system-auth": "auth required pam_env.so\n"}
    assert again.cached and again.files == first.files and len(calls) == 1
    # A kept entry for another key, or another folder, isn't believed.
    [kept] = cache.glob("*.contents.json")
    data = json.loads(kept.read_text())
    kept.write_text(json.dumps(dict(data, signer="0" * 40)))
    assert verifier._cached_contents(lookup, TEMPLATES) is None
    kept.write_text(json.dumps(dict(data, files={"/etc/shadow": "x"})))
    assert verifier._cached_contents(lookup, TEMPLATES) is None
    # Ubuntu has no authselect: not asked.
    noble = Lookup("ubuntu", "24.04", "authselect-libs", "1", "amd64")
    assert not verifier.contents(noble, TEMPLATES).found


# === Arch and Omarchy (pacman) ===========================================================

PAMBASE = "pambase-20260616-1-any.pkg.tar.zst"
OMARCHY_KEYRING = "omarchy-keyring-20261203-2-any.pkg.tar.zst"
MIRROR_CORE = f"{pacman.MIRROR}/core/os/x86_64"
OMARCHY_REPO = f"{pacman.OMARCHY}/x86_64"
BASH = "/usr/bin/bash"


@needs_gpgv
def test_real_arch_and_omarchy_packages_verify_with_their_own_keys_only():
    for file, keys, other in (
        (PAMBASE, pacman.ARCH_KEYS, pacman.OMARCHY_KEYS),
        (OMARCHY_KEYRING, pacman.OMARCHY_KEYS, pacman.ARCH_KEYS),
    ):
        package = (FIXTURES / file).read_bytes()
        signature = (FIXTURES / f"{file}.sig").read_bytes()
        assert gpg.verify_detached(signature, package, keys) in gpg.fingerprints(keys)
        with pytest.raises(gpg.SignatureError):
            gpg.verify_detached(signature, package, other)
    info, files = pacman.package_files((FIXTURES / PAMBASE).read_bytes(), PAMBASE)
    assert (info["pkgname"], info["pkgver"], info["arch"]) == ("pambase", "20260616-1", "any")
    assert info["builddate"] == "1781584803"
    assert files["/etc/pam.d/system-auth"]["mode"] == "0644"
    assert not set(files) & pacman.METADATA  # .PKGINFO, .MTREE… aren't installed files


@needs_gpgv
def test_real_pambase_found_through_the_verifier():
    site = Site()
    site.files[f"{MIRROR_CORE}/{PAMBASE}"] = (FIXTURES / PAMBASE).read_bytes()
    site.files[f"{MIRROR_CORE}/{PAMBASE}.sig"] = (FIXTURES / f"{PAMBASE}.sig").read_bytes()
    lookup = Lookup("arch", "", "pambase", "20260616-1", "any", built=1781584803)
    official = Verifier(None, fetcher=site).package(lookup)
    assert official.found and official.source == f"{MIRROR_CORE}/{PAMBASE}"
    assert "/etc/pam.d/system-login" in official.files


def make_pkg(
    name="bash", version="5.3.9-1", arch="x86_64", built=1781584803, files=None, info=None
):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        text = (
            info
            if info is not None
            else (
                f"pkgname = {name}\npkgver = {version}\narch = {arch}\nbuilddate = {built}\n"
            ).encode()
        )
        for path, data in {
            "/.PKGINFO": text,
            "/.MTREE": b"made up",
            **(files if files is not None else {BASH: UNIX_BYTES}),
        }.items():
            member = tarfile.TarInfo(path.lstrip("/"))
            member.size, member.mode = len(data), 0o755
            tar.addfile(member, io.BytesIO(data))
    return zstd.compress(raw.getvalue())  # fmt: skip


@pytest.fixture
def two_keys(keys, monkeypatch):
    """Arch's packagers stand for the "good" key, Omarchy's for the "other"."""
    names = {n: "good" for n in gpg.KEYS} | {"omarchy": "other"}
    monkeypatch.setattr(gpg, "KEYS", {n: (keys.fpr[k], "-") for n, k in names.items()})
    monkeypatch.setattr(
        gpg, "_keyring", lambda wanted: b"".join(keys.public[names[n]] for n in wanted)
    )
    return keys


def publish(site, keys, url, package, key="good"):
    site.files[url] = package
    site.files[url + ".sig"] = keys.detach(package, key)


def bash(system="arch", **kw):
    kw.setdefault("built", 1781584803)
    return Lookup(system, "", "bash", "5.3.9-1", "x86_64", **kw)


def test_pacman_package_at_the_mirror_then_the_archive(two_keys):
    site = Site()
    file = "bash-5.3.9-1-x86_64.pkg.tar.zst"
    publish(site, two_keys, f"{pacman.ARCHIVE}/b/bash/{file}", make_pkg())
    official = Verifier(None, fetcher=site).package(bash())
    assert official.found and official.files[BASH]["sha256"] == sha(UNIX_BYTES)
    assert official.source == f"{pacman.ARCHIVE}/b/bash/{file}"
    # The mirror, then the archive, each asked for the signature first: no package is
    # downloaded where there is no signature. A plain Arch machine never asks Omarchy's.
    assert site.asked[0] == f"{MIRROR_CORE}/{file}.sig"
    assert f"{MIRROR_CORE}/{file}" not in site.asked
    assert not any(u.startswith(pacman.OMARCHY) for u in site.asked)
    # Without the archive (verify.older_versions off) an old version isn't found.
    old = Verifier(None, fetcher=site, vaults=False).package(bash())
    assert not old.found and old.unlisted == "version" and not old.transient


def test_an_omarchy_build_is_never_judged_against_arch_s_build_of_the_same_version(two_keys):
    site = Site()
    file = "bash-5.3.9-1-x86_64.pkg.tar.zst"
    omarchy_build = make_pkg(built=1781500000, files={BASH: TROJAN})
    publish(site, two_keys, f"{OMARCHY_REPO}/{file}", omarchy_build, key="other")
    publish(site, two_keys, f"{MIRROR_CORE}/{file}", make_pkg())
    verifier = Verifier(None, fetcher=site)
    # The installed build is Arch's: Omarchy's, though first, isn't it.
    arch_build = verifier.package(bash(repositories=("omarchy", "core")))
    assert arch_build.found and arch_build.files[BASH]["sha256"] == sha(UNIX_BYTES)
    # On an Omarchy machine Omarchy's repository is asked even when pacman.conf isn't known.
    arch_build = verifier.package(bash(system="omarchy"))
    assert arch_build.found and arch_build.files[BASH]["sha256"] == sha(UNIX_BYTES)
    # The installed build is Omarchy's.
    found = verifier.package(bash("omarchy", built=1781500000, repositories=("omarchy", "core")))
    # ...which a plain Arch machine never takes, even one whose pacman.conf lists Omarchy's.
    assert not verifier.package(bash(built=1781500000)).found
    assert not verifier.package(bash(built=1781500000, repositories=("omarchy",))).found
    assert found.found and found.files[BASH]["sha256"] == sha(TROJAN)
    assert found.signer == two_keys.fpr["other"]
    # A build neither has: not the installed one, and the reason says what was found.
    neither = verifier.package(bash(built=1781000000))
    assert not neither.found and neither.unlisted == "version"
    assert "another build than the installed one (built 2026-06-" in neither.reason


def test_pacman_attacks(two_keys):
    file = "bash-5.3.9-1-x86_64.pkg.tar.zst"

    def asked(package, url=f"{MIRROR_CORE}/{file}", key="good", lookup=None):
        site = Site()
        publish(site, two_keys, url, package, key)
        return Verifier(None, fetcher=site).package(lookup or bash())

    assert asked(make_pkg()).found
    # Arch's package signed with Omarchy's key, or Omarchy's with Arch's: each repository's
    # packages are held to its own keys.
    refused = asked(make_pkg(), key="other")
    assert not refused.found and "signature" in refused.reason
    # Asked again after a day, and a finding: the server named a version that can't be checked
    # (an old one signed by a packager since retired, say).
    assert not refused.transient and refused.unlisted == "version"
    assert not asked(make_pkg(), url=f"{OMARCHY_REPO}/{file}").found
    # A package changed after it was signed.
    site = Site()
    publish(site, two_keys, f"{MIRROR_CORE}/{file}", make_pkg())
    site.files[f"{MIRROR_CORE}/{file}"] = make_pkg(files={BASH: TROJAN})
    assert not Verifier(None, fetcher=site).package(bash()).found
    # A genuine package served under another package's name.
    renamed = asked(make_pkg(name="zsh"))
    assert not renamed.found and "another package than its name says" in renamed.reason
    # .PKGINFO naming the field twice.
    twice = b"pkgname = bash\npkgname = zsh\npkgver = 5.3.9-1\narch = x86_64\n"
    assert "twice" in asked(make_pkg(info=twice)).reason
    # Names and versions pacman doesn't take never reach an address.
    for lookup in (
        Lookup("arch", "", "../../etc", "1-1", "x86_64"),
        Lookup("arch", "", "bash", "5.3/../9-1", "x86_64"),
    ):
        site = Site()
        assert not Verifier(None, fetcher=site).package(lookup).found and not site.asked
    # A machine Arch doesn't build for.
    arm = Verifier(None, fetcher=Site()).package(Lookup("arch", "", "bash", "5.3.9-1", "aarch64"))
    assert not arm.found and arm.unlisted == "" and "aren't covered" in arm.reason


def test_pacman_names_are_quoted_and_old_xz_packages_found(two_keys):
    site = Site()
    file = "gtk%2B-2%3A1.0-1-x86_64.pkg.tar.xz"
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        text = b"pkgname = gtk+\npkgver = 2:1.0-1\narch = x86_64\nbuilddate = 1\n"
        member = tarfile.TarInfo(".PKGINFO")
        member.size = len(text)
        tar.addfile(member, io.BytesIO(text))
    publish(site, two_keys, f"{pacman.ARCHIVE}/g/gtk%2B/{file}", lzma.compress(raw.getvalue()))
    found = Verifier(None, fetcher=site).package(
        Lookup("arch", "", "gtk+", "2:1.0-1", "x86_64", built=1)
    )
    assert found.found and found.files == {}


def test_pacman_cache_keys(two_keys, tmp_path):
    # An Ubuntu or rpm lookup's cache key is what it was before A.4.
    assert NOBLE.key() == {
        "system": "ubuntu", "release": "24.04", "package": "libpam-modules",
        "version": "1.5.3-5ubuntu5.7", "arch": "amd64",
    }  # fmt: skip
    # A pacman one keeps its build date; the repositories' order isn't part of it.
    assert bash(repositories=("core",)).key() == dict(bash().key())
    assert bash().key()["built"] == 1781584803
    site = Site()
    publish(site, two_keys, f"{MIRROR_CORE}/bash-5.3.9-1-x86_64.pkg.tar.zst", make_pkg())
    cache = tmp_path / "cache"
    cache.mkdir(mode=0o700)
    assert Verifier(cache, fetcher=site).package(bash()).found
    again = Verifier(cache, fetcher=Site()).package(bash(repositories=("omarchy",)))
    assert again.found and again.cached
    # Another build of the same version isn't the kept one.
    assert not Verifier(cache, fetcher=Site()).package(bash(built=1)).cached


def test_arch_s_archive_redirects_what_it_doesn_t_hold(two_keys):
    file = "bash-5.3.9-1-x86_64.pkg.tar.zst"
    site = Site()
    site.redirect_missing = pacman.ARCHIVE
    # A made-up version: no such package anywhere, remembered for a day, not asked every run.
    missing = Verifier(None, fetcher=site).package(bash())
    assert not missing.found and not missing.transient and missing.unlisted == "version"
    # pacman.conf putting Arch's repositories first doesn't stop Omarchy's being asked.
    publish(site, two_keys, f"{OMARCHY_REPO}/{file}", make_pkg(), key="other")
    found = Verifier(None, fetcher=site).package(bash("omarchy", repositories=("core", "extra")))
    assert found.found and found.source == f"{OMARCHY_REPO}/{file}"


def test_one_server_s_trouble_doesn_t_stop_the_others(two_keys):
    file = "bash-5.3.9-1-x86_64.pkg.tar.zst"
    site = Site()
    site.errors[f"{OMARCHY_REPO}/{file}.sig"] = FetchError("the server answered 500")
    publish(site, two_keys, f"{MIRROR_CORE}/{file}", make_pkg())
    assert Verifier(None, fetcher=site).package(bash("omarchy")).found
    # Found nowhere: this machine's trouble is said, and asked again.
    del site.files[f"{MIRROR_CORE}/{file}"]
    failed = Verifier(None, fetcher=site).package(bash("omarchy"))
    assert not failed.found and failed.transient and "500" in failed.reason


def test_a_package_too_large_is_remembered_not_downloaded_every_run(two_keys, monkeypatch):
    monkeypatch.setattr(pacman, "MAX_PACKAGE", 100)
    site = Site()
    publish(site, two_keys, f"{MIRROR_CORE}/bash-5.3.9-1-x86_64.pkg.tar.zst", make_pkg())
    large = Verifier(None, fetcher=site).package(bash())
    assert not large.found and not large.transient and "larger than the limit" in large.reason


def test_another_build_at_the_mirror_isn_t_downloaded_again_from_the_archive(two_keys):
    file = "bash-5.3.9-1-x86_64.pkg.tar.zst"
    site = Site()
    publish(site, two_keys, f"{MIRROR_CORE}/{file}", make_pkg(built=5))
    publish(site, two_keys, f"{pacman.ARCHIVE}/b/bash/{file}", make_pkg(built=5))
    assert not Verifier(None, fetcher=site).package(bash()).found
    assert f"{pacman.ARCHIVE}/b/bash/{file}.sig" not in site.asked


def test_omarchy_s_keys_count_only_for_omarchy():
    from checker.verify import pinned_for

    assert pinned_for("arch", "") == gpg.fingerprints(pacman.ARCH_KEYS)
    assert pinned_for("omarchy", "4.6.1") == gpg.fingerprints(pacman.KEY_NAMES)


def test_a_pacman_lookup_needs_the_installed_build_and_this_machine_s_trouble_is_said(
    two_keys, monkeypatch
):
    site = Site()
    publish(site, two_keys, f"{MIRROR_CORE}/bash-5.3.9-1-x86_64.pkg.tar.zst", make_pkg())
    # Without a build date, any signed build would do: nothing is asked.
    unknown = Verifier(None, fetcher=site).package(bash(built=None))
    assert not unknown.found and "which build" in unknown.reason and not site.asked
    # A Python whose tarfile can't be held to the reader: asked again, never remembered.
    monkeypatch.setattr(deb, "_strict", lambda: False)
    unfit = Verifier(None, fetcher=site).package(bash())
    assert not unfit.found and unfit.transient and "reads tar archives another way" in unfit.reason


def test_an_old_unmarked_pacman_marker_is_asked_again(two_keys, tmp_path):
    import json
    import time

    cache = tmp_path / "cache"
    cache.mkdir(mode=0o700)
    site = Site()
    publish(site, two_keys, f"{MIRROR_CORE}/bash-5.3.9-1-x86_64.pkg.tar.zst", make_pkg(), "other")
    refused = Verifier(cache, fetcher=site).package(bash())
    assert refused.unlisted == "version"
    marker = next(cache.rglob("*.missing"))
    kept = json.loads(marker.read_text())
    assert Verifier(cache, fetcher=Site()).package(bash()).cached  # remembered for a day
    # One kept before #421, unmarked: not reused, so the package is asked about again.
    marker.write_text(json.dumps(dict(kept, unlisted="", at=time.time())))
    again = Verifier(cache, fetcher=site).package(bash())
    assert not again.cached and again.unlisted == "version"


def _database(entries: dict[str, bytes]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return zstd.compress(raw.getvalue())


def test_omarchy_s_package_names_from_its_repository_database():
    url = f"{OMARCHY_REPO}/omarchy.db"
    site = Site()
    site.files[url] = _database({
        "yay-12.5.0-1/desc": b"%NAME%\nyay\n", "omarchy-keyring-20261203-2/desc": b"",
        "walker-bin-2.1.0-1/desc": b"", "walker-bin-2.1.0-1/files": b"",
        "Not_A_Name-1-1/desc": b"", "odd/desc": b"",
    })  # fmt: skip
    verifier = Verifier(None, fetcher=site)
    assert verifier.omarchy_names() == {"yay", "omarchy-keyring", "walker-bin"}
    assert verifier.omarchy_names() and site.asked == [url]  # once a run
    # Not there, cut off, or not a database: a reason, never an error.
    for files, down in (({}, False), ({url: b"not zstd"}, False), ({}, True)):
        site = Site()
        site.files, site.down = dict(files), down
        said = Verifier(None, fetcher=site).omarchy_names()
        assert isinstance(said, str) and said.startswith("Omarchy's package list couldn't be read")
    site = Site()
    site.files[url] = _database({"odd/desc": b""})
    assert "lists no packages" in Verifier(None, fetcher=site).omarchy_names()
    # A path that climbs out refuses the whole list.
    site.files[url] = _database({"yay-1-1/desc": b"", "../evil-1-1/desc": b""})
    assert "climbs out" in Verifier(None, fetcher=site).omarchy_names()


def test_an_unread_omarchy_list_keeps_why_for_the_run():
    url = f"{OMARCHY_REPO}/omarchy.db"
    site = Site()
    out_of_time = FetchError("out of time")
    out_of_time.starved = True
    site.errors[url] = out_of_time
    verifier = Verifier(None, fetcher=site)
    assert isinstance(verifier.omarchy_names(), str)
    assert verifier.omarchy_flags == {"starved": True}
