"""Arch's and Omarchy's packages, from their own repositories, each checked against its detached
signature with the keys pacman itself trusts (plans/arch-omarchy-plan-2026-12-17.md, A.4).

The files are read from the signed package (.pkg.tar.zst) the way deb.py reads a .deb: in memory,
nothing written out, no link followed. Which repository's build is the installed one is settled by
the package's own .PKGINFO: its name, version, architecture and build date must be the installed
package's, so an Omarchy build is never judged against Arch's build of the same version, or the
other way round. A package is tried at Arch's mirror (current versions), then Arch's archive
(older ones, back to about 2019: what is older has moved to archive.org, which isn't asked);
Omarchy's repository keeps what it keeps, so an old Omarchy build can be gone. Omarchy's repository
and keys count only on an Omarchy machine (os-release's ID): a pacman.conf is the server's word, and
the cache is shared by every server with the same package.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from urllib.parse import quote

from checker.verify import deb, gpg
from checker.verify.fetch import Fetcher, FetchError
from checker.verify.words import show

PackageError = deb.PackageError

SYSTEMS = ("arch", "omarchy")
ARCH_KEYS = ("archlinux",)
OMARCHY_KEYS = ("omarchy",)
KEY_NAMES = ARCH_KEYS + OMARCHY_KEYS
MIRROR = "https://geo.mirror.pkgbuild.com"
ARCHIVE = "https://archive.archlinux.org/packages"
OMARCHY = "https://pkgs.omarchy.org/stable"
# The repositories whose packages can be checked; tried in the server's pacman.conf order, then
# the rest in this one (the build date, not the order, decides which one is the installed build).
REPOSITORIES = ("omarchy", "core", "extra", "multilib")
ARCH_REPOSITORIES = ("core", "extra", "multilib")
FOLDER = "x86_64"  # the repositories' folder; "any" packages are in each machine's folder
ARCHES = ("x86_64", "any")
MAX_PACKAGE = 128 * 1024 * 1024
MAX_SIGNATURE = 16 * 1024
MAX_PKGINFO = 1024 * 1024
# Omarchy's repository database (about 120 KiB packed in 2026), and what it may unpack to.
MAX_DATABASE = 16 * 1024 * 1024
MAX_DATABASE_TEXT = 128 * 1024 * 1024
# The package's own metadata: in the archive, never installed.
METADATA = frozenset({"/.PKGINFO", "/.BUILDINFO", "/.MTREE", "/.INSTALL", "/.CHANGELOG"})
NAME = re.compile(r"[a-z0-9@_+][a-z0-9@._+-]{0,127}")
VERSION = re.compile(r"(?:[0-9]{1,10}:)?[A-Za-z0-9._+~]{1,128}-[0-9]{1,10}(?:\.[0-9]{1,10})?")


def pkginfo(text: bytes) -> dict[str, str]:
    """.PKGINFO's single-valued fields ("pkgname = bash"); one given twice refuses it."""
    if len(text) > MAX_PKGINFO:
        raise PackageError(".PKGINFO is larger than the limit")
    fields: dict[str, str] = {}
    for line in text.decode("utf-8", "replace").split("\n"):
        if line.startswith("#") or " = " not in line:
            continue
        key, value = line.split(" = ", 1)
        if key in ("pkgname", "pkgver", "arch", "builddate"):
            if key in fields:
                raise PackageError(f".PKGINFO gives {key} twice")
            fields[key] = value
    return fields


def package_files(package: bytes, name: str) -> tuple[dict[str, str], dict[str, dict]]:
    """(.PKGINFO's fields, the files) of a pacman package held in memory; `name` is its file name,
    whose ending says how it is compressed."""
    deb.readable("pacman")
    blob = deb.decompress(package, name, deb.MAX_DATA)
    files, kept = deb.archive_files(blob, wanted=("/.PKGINFO",))
    if "/.PKGINFO" not in kept:
        raise PackageError(f"{show(name)} has no .PKGINFO")
    return pkginfo(kept["/.PKGINFO"]), {p: f for p, f in files.items() if p not in METADATA}


def _when(builddate: str | None) -> str:
    """A build date as a reader takes it: 2026-06-15 21:40 UTC."""
    try:
        return datetime.fromtimestamp(int(builddate or ""), UTC).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, OverflowError, OSError):
        return show(builddate)


def _missing(words: str, unlisted: str = "version") -> PackageError:
    error = PackageError(words)
    error.unlisted = unlisted
    return error


class Pacman:
    def __init__(
        self,
        fetcher: Fetcher,
        archive: bool = True,
        mirror: str = MIRROR,
        archive_url: str = ARCHIVE,
        omarchy: str = OMARCHY,
    ):
        self.fetcher = fetcher
        self.archive = archive_url if archive else None
        self.mirror = mirror
        self.omarchy = omarchy

    def omarchy_names(self) -> frozenset[str]:
        """The names of the packages Omarchy's repository has now, from its database (the
        Arch and Omarchy plan, A.5b). It isn't signed (pacman.conf's DatabaseOptional), so it only
        says which names a package built on a server would take over, never what is genuine;
        fetched over https. Raises FetchError or PackageError when it can't be read."""
        url = f"{self.omarchy}/{FOLDER}/omarchy.db"
        packed = self.fetcher.get(url, MAX_DATABASE)
        if packed is None:
            raise PackageError(f"{url} isn't there")
        deb.readable("Omarchy's repository")
        files, _ = deb.archive_files(
            deb.decompress(packed, "omarchy.db.tar.zst", MAX_DATABASE_TEXT)
        )
        names = set()
        for path in files:
            # One folder a package: "/name-pkgver-pkgrel/desc".
            entry, _, leaf = path.strip("/").partition("/")
            name = entry.rsplit("-", 2)[0] if entry.count("-") >= 2 else ""
            if leaf == "desc" and NAME.fullmatch(name):
                names.add(name)
        if not names:
            raise PackageError(f"{url} lists no packages")
        return frozenset(names)

    def files(self, lookup) -> tuple[dict[str, dict], str, str]:
        """(files, where the package came from, the signer) of the build `lookup` names: its
        `built` is the installed package's build date, `repositories` the server's order."""
        name, version, arch = lookup.package, lookup.version, lookup.arch
        if not NAME.fullmatch(name):
            raise _missing(f"{show(name)} isn't a name pacman takes", "package")
        if not VERSION.fullmatch(version):
            raise _missing(f"{show(name)} {show(version)} isn't a version pacman takes")
        if arch not in ARCHES:
            raise _missing(f"{show(arch)} packages aren't covered", "")
        if lookup.built is None:
            # Without it any signed build of the version would do, Omarchy's for Arch's: never.
            raise _missing("which build of it is installed isn't known", "")
        problems: list[str] = []
        other_builds: dict[tuple, str] = {}
        failed: FetchError | None = None
        tried: set[str] = set()
        for repository in self._order(lookup):
            for url, keys in self._places(repository, name, version, arch):
                file = (keys, url.rsplit("/", 1)[1])
                # Arch never rebuilds under one file name: another build at the mirror is
                # the same one in the archive, not downloaded twice.
                if url in tried or file in other_builds:
                    continue
                tried.add(url)
                try:
                    found = self._from(url, keys, lookup)
                except PackageError as exc:
                    if getattr(exc, "transient", False):
                        raise  # this machine's (its Python can't read the archive): asked again
                    problems.append(str(exc))
                    continue
                except FetchError as exc:
                    # One server's trouble doesn't stop the others being asked (a hostile
                    # pacman.conf can't make one fail first); said only if none has it.
                    failed = failed or exc
                    continue
                if isinstance(found, str):
                    other_builds[file] = found
                elif found is not None:
                    return found
        wanted = f"{show(name)} {show(version)}"
        if failed is not None:
            raise failed
        if problems:
            # Something at the source didn't check out (a signature by a key that has expired,
            # or a package that doesn't unpack or is over the limit). Asked again after a day, not
            # every run, since a package can be large. The server named the version, though, so
            # one it chose because it can't be checked is a finding (version_unverified), never
            # only a note.
            raise _missing(f"{wanted}: {problems[0]}")
        if other_builds:
            raise _missing(
                f"{wanted} was found, but as another build than the installed one"
                f" (built {next(iter(other_builds.values()))})"
            )
        raise _missing(f"{wanted} isn't in Arch's or Omarchy's packages")

    @staticmethod
    def _order(lookup) -> list[str]:
        """The server's repositories first, in its order; then the rest. Omarchy's only on an
        Omarchy machine, whatever the server's pacman.conf lists, so a result (found or not) is
        the same for every server that shares it from the cache."""
        allowed = REPOSITORIES if lookup.system == "omarchy" else ARCH_REPOSITORIES
        listed = [r for r in lookup.repositories or () if r in allowed]
        return list(dict.fromkeys([*listed, *allowed]))

    def _places(self, repository: str, name: str, version: str, arch: str):
        """(address, the keys its signature must be by), in the order tried."""
        files = [quote(f"{name}-{version}-{arch}.pkg.tar{end}", safe="") for end in (".zst", ".xz")]
        if repository == "omarchy":
            yield f"{self.omarchy}/{FOLDER}/{files[0]}", OMARCHY_KEYS
            return
        yield f"{self.mirror}/{repository}/os/{FOLDER}/{files[0]}", ARCH_KEYS
        if self.archive:
            for file in files:  # before 2020 Arch's packages were xz
                yield (
                    f"{self.archive}/{quote(name[0], safe='')}/{quote(name, safe='')}/{file}",
                    (ARCH_KEYS),
                )

    def _from(self, url: str, keys, lookup):
        """The package at `url`: (files, url, signer); its build date when it is another build
        than the installed one; None when it isn't there."""
        try:
            signature = self.fetcher.get(url + ".sig", MAX_SIGNATURE)
            package = self.fetcher.get(url, MAX_PACKAGE) if signature is not None else None
        except FetchError as exc:
            if exc.redirected:
                return None  # Arch's archive sends what it doesn't hold to archive.org
            if exc.too_large:
                # Not this machine's trouble, and not worth the download again every run.
                raise PackageError(f"{url} is larger than the limit") from None
            raise
        if signature is None or package is None:
            return None
        try:
            signer = gpg.verify_detached(signature, package, keys)
        except gpg.SignatureError as exc:
            raise PackageError(f"{url}: {exc}") from None
        info, files = package_files(package, url)
        said = (info.get("pkgname"), info.get("pkgver"), info.get("arch"))
        if said != (lookup.package, lookup.version, lookup.arch):
            raise PackageError(f"{url} is another package than its name says")
        if info.get("builddate") != str(lookup.built):
            return _when(info.get("builddate"))
        return files, url, signer
