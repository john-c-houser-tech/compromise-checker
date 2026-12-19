"""Asking for passwords. A typed one is kept in memory for one run. One the person chose to save,
so scheduled checks can run, is in a file only the tool's account can read, beside this machine's
key (security and privacy policy §6; John, 2026-12-19)."""

import getpass
import json
import os
from pathlib import Path

from checker.files import atomic_write, locked
from checker.inventory import Host, home

KEYRING_SERVICE = "compromise-checker"
SAVED_FILE = "server-passwords.json"
# Where a password comes from without anyone typing it, so an unattended check can run.
STORED_SOURCES = frozenset({"keyring", "saved"})


class SavedPasswordsUnreadable(RuntimeError):
    pass


def keyring_username(host: Host) -> str:
    """The keyring entry for a host: scoped to user, address and port, so two
    servers behind one address on different ports keep separate passwords."""
    return f"{host.user}@{host.address}:{host.port}"


def _saved_path(base: Path | None) -> Path:
    return (base or home()) / SAVED_FILE


def _read_saved(path: Path) -> dict[str, str]:
    try:
        # A copy put back with wider permissions, such as from a backup, is only the owner's again.
        if path.stat().st_mode & 0o077:
            os.chmod(path, 0o600)
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise SavedPasswordsUnreadable(f"the saved passwords can't be read ({path})") from exc
    if not isinstance(data, dict) or not all(
        isinstance(key, str) and isinstance(value, str) for key, value in data.items()
    ):
        raise SavedPasswordsUnreadable(f"the saved passwords aren't what this tool wrote ({path})")
    return data


def saved_password(host: Host, base: Path | None = None) -> str | None:
    """The password saved for this account at this address and port. Saved under all three, so a
    server whose address changes is never sent the old one's password."""
    return _read_saved(_saved_path(base)).get(keyring_username(host))


def save_password(host: Host, password: str | None, base: Path | None = None) -> str | None:
    """Save it, or with None take it away. What was saved before, so a caller whose change
    doesn't go through can put it back as it was."""
    path = _saved_path(base)
    with locked(path):
        saved = _read_saved(path)
        before = saved.get(keyring_username(host))
        if password is None:
            saved.pop(keyring_username(host), None)
        else:
            saved[keyring_username(host)] = password
        if saved.get(keyring_username(host)) != before:
            atomic_write(path, json.dumps(saved, indent=1, sort_keys=True) + "\n", mode=0o600)
        return before


def forget_password(host: Host, base: Path | None = None) -> bool:
    """Whether there was one to forget."""
    return save_password(host, None, base) is not None


def password_for(host: Host) -> str:
    """The password for `host`: saved by this tool, from the OS keyring, or asked."""
    if host.password_source == "saved":  # noqa: S105 - a source name, not a password
        password = saved_password(host)
        if password is None:
            raise RuntimeError(
                f"no password is saved for {keyring_username(host)}: save it on the server's"
                " Manage page"
            )
        return password
    if host.password_source == "keyring":  # noqa: S105 - a source name, not a password
        try:
            import keyring
        except ImportError as exc:
            raise RuntimeError(
                "password_source is 'keyring' but the keyring package is not installed"
                " (pip install 'checker[keyring]')"
            ) from exc
        password = keyring.get_password(KEYRING_SERVICE, keyring_username(host))
        if password is None:
            raise RuntimeError(
                f"no password in the keyring for service {KEYRING_SERVICE!r},"
                f" username {keyring_username(host)!r}"
            )
        return password
    return getpass.getpass(f"Password for {host.user}@{host.address}:{host.port} ({host.name}): ")
