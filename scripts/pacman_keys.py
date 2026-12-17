#!/usr/bin/env python3
"""Make the keys the checker pins for Arch's and Omarchy's packages (checker/verify/keys), from
the keyrings an up-to-date Arch or Omarchy machine has in /usr/share/pacman/keyrings, which pacman
installed from the signed archlinux-keyring and omarchy-keyring packages.

pacman trusts a package signature when the key that made it is valid in its own keyring: Arch's
master keys (archlinux-trusted) are trusted, and a packager's key is valid once enough of them
have certified it; a key in a -revoked list is never valid. This script repeats that decision in a
throwaway GnuPG folder, the way `pacman-key --populate` does (a local key signs the trusted keys),
and keeps the keys that come out fully valid, master keys left out (they certify, they don't sign
packages). Omarchy's trusted keys sign its packages themselves, so they are kept as they are.

    python3 scripts/pacman_keys.py                # from /usr/share/pacman/keyrings
    python3 scripts/pacman_keys.py --check        # says whether the pinned files are current

Run it from an up-to-date machine before a release; the files it writes are reviewed like code.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

KEYS_DIR = Path(__file__).resolve().parent.parent / "checker" / "verify" / "keys"
# The keyring name pacman reads, and the file stem the checker pins it under.
RINGS = {"archlinux": "archlinux-packagers", "omarchy": "omarchy"}


def _gpg(home: str, *args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(  # noqa: S603 - gpg, fixed arguments
        ["gpg", "--homedir", home, "--batch", "--yes",  # noqa: S607
         "--pinentry-mode", "loopback", "--passphrase", "", *args],
        input=data, capture_output=True, check=True,
    ).stdout  # fmt: skip


def _listed(path: Path) -> list[str]:
    """The fingerprints a -trusted or -revoked file names ("FPR:4:" or "FPR" a line)."""
    if not path.exists():
        return []
    return [line.split(":")[0].strip().upper() for line in path.read_text().split() if line]


def valid_keys(folder: Path, name: str) -> tuple[list[str], bytes]:
    """(the fingerprints pacman would take a package signature from, those keys exported)."""
    trusted, revoked = _listed(folder / f"{name}-trusted"), set(_listed(folder / f"{name}-revoked"))
    with tempfile.TemporaryDirectory(prefix="pk", dir="/tmp") as home:
        _gpg(home, "--import", str(folder / f"{name}.gpg"))
        if name == "omarchy":
            keep = [f for f in trusted if f not in revoked]
        else:
            _gpg(home, "--quick-gen-key", "local <local@localhost.invalid>", "ed25519", "sign")
            for fingerprint in trusted:
                _gpg(home, "--quick-lsign-key", fingerprint)
            ownertrust = "".join(f"{f}:4:\n" for f in trusted).encode()
            _gpg(home, "--import-ownertrust", data=ownertrust)
            _gpg(home, "--check-trustdb")
            listing = _gpg(home, "--with-colons", "--list-keys").decode()
            keep, validity = [], None
            for line in listing.splitlines():
                fields = line.split(":")
                if fields[0] == "pub":
                    validity = fields[1]
                elif fields[0] == "fpr" and validity is not None:
                    fingerprint, valid = fields[9].upper(), validity == "f"
                    validity = None
                    if valid and fingerprint not in revoked and fingerprint not in trusted:
                        keep.append(fingerprint)
        keep.sort()
        exported = _gpg(home, "--armor", "--export-options", "export-minimal,export-clean",
                        "--export", *keep)  # fmt: skip
        kill = ["gpgconf", "--homedir", home, "--kill", "all"]
        subprocess.run(kill, capture_output=True)  # noqa: S603, S607 - its own agent
    return keep, exported


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--keyrings", type=Path, default=Path("/usr/share/pacman/keyrings"))
    parser.add_argument("--check", action="store_true", help="only compare with the pinned files")
    args = parser.parse_args()
    if shutil.which("gpg") is None:
        print("gpg is needed", file=sys.stderr)
        return 2
    stale = False
    for name, stem in RINGS.items():
        keep, exported = valid_keys(args.keyrings, name)
        listing = "".join(f"{f}\n" for f in keep)
        listed = KEYS_DIR / f"{stem}.txt"
        if args.check:
            current = listed.exists() and listed.read_text().split() == keep
            print(f"{stem}: {len(keep)} keys, {'current' if current else 'NOT current'}")
            stale |= not current
            continue
        listed.write_text(listing)
        (KEYS_DIR / f"{stem}.asc").write_bytes(exported)
        print(f"{stem}: {len(keep)} keys written")
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
