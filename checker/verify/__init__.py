"""Checking server files against the distribution's own signed packages, off the server.

Issue #189 (plan: plans/pam-offserver-verify-plan-2026-11-21.md). With
root, an intruder can forge every record on a server, so a changed PAM
module can only be explained by evidence the server didn't supply: the
distribution's official package for the version the server claims, its
signature checked here with pinned keys, and the module's SHA-256
compared by path.

The server's claims (system, release, package, version, architecture) are
only used to find the package. A false claim finds nothing, or a package
whose file doesn't match; either way nothing is explained.

`Verifier.package` never raises: every failure is an `Official` with no
files and a reason, so a caller keeps the finding high and says why.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from checker.verify import deb, gpg, pacman, rpm
from checker.verify.fetch import Fetcher, FetchError, HttpFetcher, RunClock
from checker.verify.words import show

CACHE_FORMAT = 3  # 2: rpm's %ghost files kept; 3: each file's mode (#250)
CONTENTS_FORMAT = 1  # cached file contents (authselect's templates, #250)
MISSING_FOR = 24 * 3600  # seconds a package that wasn't found is not asked about again


@dataclass(frozen=True)
class Lookup:
    """What the server says: os-release's ID and VERSION_ID, the package,
    its version (rpm: [epoch:]version-release) and the package's own
    architecture (amd64 or all; x86_64 or noarch).

    Every field is the server's claim. A match proves only that the file
    is the distribution's genuine file for the package and version given
    here, so the caller has to hold system, release and architecture to
    what an earlier collection saw (plan, V.4/V.5)."""

    system: str
    release: str
    package: str
    version: str
    arch: str
    # pacman's (A.4): the installed package's build date, which picks out the one build that is
    # the installed one, and the server's repositories in pacman.conf's order, which only say
    # where to look first. Neither is part of the cache key's form for other systems.
    built: int | None = None
    repositories: tuple[str, ...] = field(default=(), compare=False)

    def key(self) -> dict:
        """The lookup as the cache keeps it: the five claims, and the build date when there is
        one (so an Ubuntu or rpm entry kept before A.4 is still found). The repositories' order
        changes where a package is looked for, never which build is the answer."""
        kept = asdict(self)
        kept.pop("repositories")
        if kept["built"] is None:
            kept.pop("built")
        return kept


UNLISTED = ("", "package", "version", "arch")


@dataclass
class Official:
    """A package's files as the distribution signed them, or why not."""

    lookup: Lookup
    files: dict[str, dict] | None = (
        None  # path -> {"sha256": hex, "mode": "0644"}, {"link": target}, {"ghost": True}
    )
    source: str = ""
    signer: str = ""
    reason: str = ""
    cached: bool = field(default=False, compare=False)
    # The failure was this machine's (no network, out of time, no gpgv, an
    # error), not the package's: worth asking again later, never stored.
    transient: bool = field(default=False, compare=False)
    # Of those, this machine couldn't reach the servers at all (FetchError.offline).
    offline: bool = field(default=False, compare=False)
    # The run gave this host no (more) time (FetchError.starved).
    starved: bool = field(default=False, compare=False)
    # Why the distribution's signed packages can't vouch for it, when the
    # package is the server's own business rather than this machine's or the
    # system's (not covered, a subscription): "package", no such package (a
    # vendor's, or a name the server made up); "version", the package but not
    # that version, architecture or file (an old one, ESM, or a made-up one).
    unlisted: str = field(default="", compare=False)

    @property
    def found(self) -> bool:
        return self.files is not None


@dataclass
class Contents:
    """Some of a package's files as the distribution signed them (text), or why not."""

    lookup: Lookup
    prefix: str
    files: dict[str, str] | None = None  # path -> its text
    source: str = ""
    signer: str = ""
    reason: str = ""
    cached: bool = field(default=False, compare=False)
    transient: bool = field(default=False, compare=False)
    offline: bool = field(default=False, compare=False)
    starved: bool = field(default=False, compare=False)

    @property
    def found(self) -> bool:
        return self.files is not None


# Merged /usr: the pairs a package's path may be reported under instead.
ALIASES = {"/bin": "/usr/bin", "/sbin": "/usr/sbin", "/lib": "/usr/lib", "/lib64": "/usr/lib64"}


def package_paths(path: str, merged: dict[str, str]) -> list[str]:
    """The paths a server file may have in its package: itself, and, where
    the server reports that top folder merged, the same file under the
    other name. Only the fixed pairs in ALIASES count."""
    found = [path]
    for short, long in ALIASES.items():
        if merged.get(short) != long:
            continue
        if path.startswith(long + "/"):
            found.append(short + path[len(long) :])
        elif path.startswith(short + "/"):
            found.append(long + path[len(short) :])
    return found


def compare(official: Official, path: str, sha256: str, merged: dict[str, str]) -> str:
    """'matched', 'differs', 'absent' (the package has no such file), 'link'
    (the package ships a link there, so there is nothing to hash) or 'ghost'
    (the package lists the path but ships nothing: rpm's %ghost)."""
    if not official.found:
        raise ValueError("compare needs a package that was found")
    entries = [official.files[p] for p in package_paths(path, merged) if p in official.files]
    if not entries:
        return "absent"
    if any(e.get("sha256") == (sha256 or "").lower() for e in entries):
        return "matched"
    if all(e.get("ghost") for e in entries):
        return "ghost"
    if all("link" in e for e in entries):
        return "link"
    return "differs"


def compare_mode(official: Official, path: str, sha256: str, mode: str | None,
                 merged: dict[str, str]) -> str | None:  # fmt: skip
    """For a file whose content matched: 'matched' when the package gives it the same mode
    (permission bits, as the snapshot writes them: "0644"), 'mode_differs' when it doesn't,
    None when that can't be said (no mode recorded on either side)."""
    if not isinstance(mode, str) or not re.fullmatch(r"[0-7]{3,4}", mode):
        return None
    wanted = f"{int(mode, 8) & 0o7777:04o}"
    modes = [
        e.get("mode")
        for p in package_paths(path, merged)
        if (e := official.files.get(p)) and e.get("sha256") == (sha256 or "").lower()
    ]
    if not modes or any(m is None for m in modes):
        return None
    return "matched" if wanted in modes else "mode_differs"


class Verifier:
    """One verification run: shares downloaded signed lists between the
    servers it is asked about, and keeps verified results in `cache_dir`."""

    def __init__(
        self,
        cache_dir: Path | None,
        fetcher: Fetcher | None = None,
        deadline: float = 60.0,
        ubuntu_archive: str = deb.ARCHIVE,
        ubuntu_snapshot: str | None = deb.SNAPSHOT,
        launchpad: str | None = deb.LAUNCHPAD,
        rpm_mirrors: dict[str, dict] | None = None,
        lists_dir: Path | None = None,
        vaults: bool = True,
        run: RunClock | None = None,
    ):
        self.cache_dir = cache_dir
        self.fetcher = fetcher or HttpFetcher(deadline, run)
        self.ubuntu = deb.Ubuntu(
            self.fetcher, ubuntu_archive, ubuntu_snapshot or "", launchpad, lists_dir=lists_dir
        )
        self.rpm = rpm.Rpm(self.fetcher, rpm_mirrors, vaults=vaults)
        self.pacman = pacman.Pacman(self.fetcher, archive=vaults)
        self._omarchy_names: frozenset[str] | str | None = None
        self.omarchy_flags: dict[str, bool] = {}  # why the list couldn't be read, for the run

    def omarchy_names(self) -> frozenset[str] | str:
        """The names in Omarchy's repository (pacman.Pacman.omarchy_names), asked once (a verifier
        is made for each server's check); a reason instead when they can't be read."""
        if self._omarchy_names is None:
            try:
                self._omarchy_names = self.pacman.omarchy_names()
            except Exception as exc:  # noqa: BLE001 - the contract: a reason, never an error
                self._omarchy_names = f"Omarchy's package list couldn't be read: {exc}"[:300]
                # Kept for the run's scheduling, as a package's are (official.summary).
                self.omarchy_flags = {
                    flag: True for flag in ("offline", "starved") if getattr(exc, flag, False)
                }
        return self._omarchy_names

    def package(self, lookup: Lookup) -> Official:
        try:
            return self._package(lookup)
        except Exception as exc:  # noqa: BLE001 - the contract: a reason, never an error
            return Official(
                lookup,
                reason=f"couldn't check it: {type(exc).__name__}: {exc}"[:300],
                transient=True,
            )

    def _package(self, lookup: Lookup) -> Official:
        cached = self._cached(lookup)
        if cached is not None:
            return cached
        if gpg.gpgv_path() is None:
            return Official(
                lookup, reason="gpgv isn't installed on the checker's machine", transient=True
            )
        try:
            if lookup.system == "ubuntu":
                files, source, signer = self.ubuntu.files(
                    lookup.release, lookup.package, lookup.version, lookup.arch
                )
            elif lookup.system in rpm.SYSTEMS:
                files, source, signer = self.rpm.files(
                    lookup.system, lookup.release, lookup.package, lookup.version, lookup.arch
                )
            elif lookup.system in pacman.SYSTEMS:
                files, source, signer = self.pacman.files(lookup)
            elif lookup.system == "rhel":
                return Official(lookup, reason="Red Hat's packages need a subscription to download")
            else:
                return Official(lookup, reason=f"{show(lookup.system)} isn't covered")
        except (deb.PackageError, rpm.PackageError) as exc:
            missing = Official(
                lookup,
                reason=str(exc),
                transient=getattr(exc, "transient", False),
                unlisted=(
                    "" if getattr(exc, "transient", False) else getattr(exc, "unlisted", "version")
                ),
            )
            if not missing.transient:
                self._keep_missing(missing)  # not asked about again for a day
            return missing
        except FetchError as exc:
            return Official(
                lookup,
                reason=f"couldn't download: {exc}",
                transient=True,
                offline=getattr(exc, "offline", False),
                starved=getattr(exc, "starved", False),
            )
        official = Official(lookup, files, source, signer)
        self._keep(official)
        return official

    def contents(self, lookup: Lookup, prefix: str) -> Contents:
        """The text of the package's files under `prefix` (rpm systems: the whole package,
        each file held to its signed header). Never raises: a failure is a reason."""
        try:
            return self._contents(lookup, prefix)
        except Exception as exc:  # noqa: BLE001 - the contract: a reason, never an error
            return Contents(
                lookup,
                prefix,
                reason=f"couldn't check it: {type(exc).__name__}: {exc}"[:300],
                transient=True,
            )

    def _contents(self, lookup: Lookup, prefix: str) -> Contents:
        if lookup.system not in rpm.SYSTEMS:
            return Contents(lookup, prefix, reason=f"{show(lookup.system)} isn't covered")
        cached = self._cached_contents(lookup, prefix)
        if cached is not None:
            return cached
        if gpg.gpgv_path() is None:
            return Contents(
                lookup, prefix, reason="gpgv isn't installed on the checker's machine",
                transient=True,
            )  # fmt: skip
        try:
            found, source, signer = self.rpm.contents(
                lookup.system, lookup.release, lookup.package, lookup.version, lookup.arch,
                prefix,
            )  # fmt: skip
            texts = {path: body.decode("utf-8") for path, body in found.items()}
        except UnicodeDecodeError:
            return Contents(lookup, prefix, reason="the package's files there aren't text")
        except rpm.PackageError as exc:
            return Contents(
                lookup, prefix, reason=str(exc), transient=getattr(exc, "transient", False)
            )
        except FetchError as exc:
            return Contents(
                lookup,
                prefix,
                reason=f"couldn't download: {exc}",
                transient=True,
                offline=getattr(exc, "offline", False),
                starved=getattr(exc, "starved", False),
            )
        contents = Contents(lookup, prefix, texts, source, signer)
        self._keep_contents(contents)
        return contents

    def _contents_path(self, lookup: Lookup, prefix: str) -> Path | None:
        if self.cache_dir is None:
            return None
        key = json.dumps([lookup.key(), prefix, "contents"], sort_keys=True).encode()
        return self.cache_dir / f"{hashlib.sha256(key).hexdigest()}.contents.json"

    def _cached_contents(self, lookup: Lookup, prefix: str) -> Contents | None:
        path = self._contents_path(lookup, prefix)
        if path is None or not self._safe_folder():
            return None
        try:
            if not os.path.isfile(path):
                return None
            data = json.loads(path.read_text())
            if (
                data.get("format") != CONTENTS_FORMAT
                or data.get("lookup") != lookup.key()
                or data.get("prefix") != prefix
            ):
                return None
            signer = str(data["signer"])
            if signer not in pinned_for(lookup.system, lookup.release):
                return None
            files = data["files"]
            if not isinstance(files, dict) or not all(
                isinstance(k, str) and k.startswith(prefix) and isinstance(v, str)
                for k, v in files.items()
            ):
                return None
            return Contents(lookup, prefix, files, str(data["source"]), signer, cached=True)
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            return None

    def _keep_contents(self, contents: Contents) -> None:
        path = self._contents_path(contents.lookup, contents.prefix)
        if path is None:
            return
        data = {
            "format": CONTENTS_FORMAT,
            "lookup": contents.lookup.key(),
            "prefix": contents.prefix,
            "files": contents.files,
            "source": contents.source,
            "signer": contents.signer,
        }
        temporary = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if not self._safe_folder():
                return
            handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".part-")
            with os.fdopen(handle, "w") as out:
                json.dump(data, out)
            os.replace(temporary, path)
            temporary = None
        except OSError:
            pass  # a cache that can't be written only costs a download next time
        finally:
            if temporary is not None:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass

    # --- The cache: verified results only, by system, release, package, version, arch

    def _path(self, lookup: Lookup) -> Path | None:
        if self.cache_dir is None:
            return None
        key = json.dumps(lookup.key(), sort_keys=True).encode()
        return self.cache_dir / f"{hashlib.sha256(key).hexdigest()}.json"

    def _safe_folder(self) -> bool:
        """The cache folder is this user's and no one else can write to it:
        an entry there is believed without checking a signature again."""
        try:
            info = os.lstat(self.cache_dir)
        except (OSError, TypeError):
            return False
        return (
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid()
            and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        )

    def _cached(self, lookup: Lookup) -> Official | None:
        path = self._path(lookup)
        if path is None or not self._safe_folder():
            return None
        missing = self._missing(path, lookup)
        if missing is not None:
            return missing
        try:
            if not os.path.isfile(path):
                return None
            data = json.loads(path.read_text())
            if data.get("format") != CACHE_FORMAT or data.get("lookup") != lookup.key():
                return None
            signer = str(data["signer"])
            if signer not in pinned_for(lookup.system, lookup.release):
                return None  # a key no longer pinned for this system: fetch again
            files = data["files"]
            if not isinstance(files, dict) or not all(
                isinstance(v, dict)
                and set(v) in ({"sha256", "mode"}, {"link"}, {"ghost"})
                and (v.get("mode") is None or re.fullmatch(r"[0-7]{4}", str(v["mode"])))
                for v in files.values()
            ):
                return None
            return Official(lookup, files, str(data["source"]), signer, cached=True)
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            return None

    def _missing(self, path: Path, lookup: Lookup) -> Official | None:
        """A package that wasn't there, asked about less than a day ago: a
        vendor's package, say, not asked about from every server every run."""
        marker = path.with_suffix(".missing")
        try:
            data = json.loads(marker.read_text())
            if data.get("lookup") != lookup.key():
                return None
            if time.time() - float(data["at"]) > MISSING_FOR:
                return None
            if "unlisted" not in data:
                return None  # made before #224 said why: asked again
            if lookup.system in pacman.SYSTEMS and not data["unlisted"]:
                # Made before a package that doesn't check out was marked "version" (#421): asked
                # again. Only an architecture pacman's lookup refuses is still unmarked, and that
                # is refused before anything is downloaded.
                return None
            return Official(
                lookup,
                reason=str(data["reason"])[:300],
                cached=True,
                unlisted=data["unlisted"] if data["unlisted"] in UNLISTED else "",
            )
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            return None

    def _keep_missing(self, official: Official) -> None:
        path = self._path(official.lookup)
        if path is None:
            return
        data = {
            "lookup": official.lookup.key(),
            "reason": official.reason,
            "unlisted": official.unlisted,
            "at": time.time(),
        }
        try:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if not self._safe_folder():
                return
            handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".part-")
            with os.fdopen(handle, "w") as out:
                json.dump(data, out)
            os.replace(temporary, path.with_suffix(".missing"))
        except OSError:
            pass

    def _keep(self, official: Official) -> None:
        path = self._path(official.lookup)
        if path is None:
            return
        data = {
            "format": CACHE_FORMAT,
            "lookup": official.lookup.key(),
            "files": official.files,
            "source": official.source,
            "signer": official.signer,
        }
        temporary = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if not self._safe_folder():
                return
            handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".part-")
            with os.fdopen(handle, "w") as out:
                json.dump(data, out)
            os.replace(temporary, path)
            temporary = None
        except OSError:
            pass  # a cache that can't be written only costs a download next time
        finally:
            if temporary is not None:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass


def pinned_for(system: str, release: str) -> set[str]:
    """The fingerprints a result for this system and release may be signed by."""
    if system == "ubuntu":
        names = deb.KEYS
    elif system == "omarchy":
        names = pacman.KEY_NAMES
    elif system in pacman.SYSTEMS:
        names = pacman.ARCH_KEYS
    else:
        names = rpm.SYSTEMS.get(system, {}).get("keys", {}).get(release.split(".")[0], ())
    return gpg.fingerprints(names)
