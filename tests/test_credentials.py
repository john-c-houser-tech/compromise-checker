import sys
import types

import pytest

from checker import credentials
from checker.inventory import Host


def test_keyring_entries_are_scoped_by_port(monkeypatch):
    stored = {
        (credentials.KEYRING_SERVICE, "scanner@192.0.2.1:2222"): "first",
        (credentials.KEYRING_SERVICE, "scanner@192.0.2.1:2223"): "second",
    }
    fake = types.SimpleNamespace(get_password=lambda service, user: stored.get((service, user)))
    monkeypatch.setitem(sys.modules, "keyring", fake)

    def host(port):
        return Host(
            name=f"h{port}",
            address="192.0.2.1",
            port=port,
            user="scanner",
            auth="password",
            password_source="keyring",
        )

    assert credentials.password_for(host(2222)) == "first"
    assert credentials.password_for(host(2223)) == "second"
    with pytest.raises(RuntimeError, match="scanner@192.0.2.1:22'"):
        credentials.password_for(host(22))


# --- Saved by this tool, so scheduled checks can run (John, 2026-12-19) ---------------------------


def saved_host(address="192.0.2.1", port=22):
    # A password to sign in with too, so nothing else (an agent, a key file) stops a check.
    return Host(
        name="h1",
        address=address,
        port=port,
        user="checks",
        auth="password",
        sudo="password",
        password_source="saved",
    )


def test_a_saved_password_is_for_one_account_at_one_address_and_port(tmp_path, monkeypatch):
    monkeypatch.setenv("CHECKER_HOME", str(tmp_path))
    credentials.save_password(saved_host(), "first")
    assert credentials.password_for(saved_host()) == "first"
    for elsewhere in (saved_host(address="192.0.2.2"), saved_host(port=2222)):
        assert credentials.saved_password(elsewhere) is None
        with pytest.raises(RuntimeError, match="no password is saved"):
            credentials.password_for(elsewhere)
    stored = tmp_path / credentials.SAVED_FILE
    assert stored.stat().st_mode & 0o777 == 0o600
    assert credentials.forget_password(saved_host()) is True
    assert credentials.forget_password(saved_host()) is False
    assert credentials.saved_password(saved_host()) is None


def test_a_damaged_saved_passwords_file_is_said_and_never_overwritten(tmp_path, monkeypatch):
    monkeypatch.setenv("CHECKER_HOME", str(tmp_path))
    stored = tmp_path / credentials.SAVED_FILE
    for damaged in ("{not json", '["a list"]', '{"checks@192.0.2.1:22": 7}'):
        stored.write_text(damaged)
        with pytest.raises(credentials.SavedPasswordsUnreadable):
            credentials.saved_password(saved_host())
        with pytest.raises(credentials.SavedPasswordsUnreadable):
            credentials.save_password(saved_host(), "pw")
        assert stored.read_text() == damaged  # what was there stays, for someone to look at


def test_a_saved_password_lets_a_scheduled_check_run_and_a_missing_one_is_said(
    tmp_path, monkeypatch
):
    from checker import schedule

    monkeypatch.setenv("CHECKER_HOME", str(tmp_path))
    host = saved_host()
    # None saved yet: a check someone starts asks for it, and a scheduled one says what's missing.
    assert schedule.needs_typed_password(host)
    assert schedule.host_problems_in_plain_words(host, environ={}) == []
    assert schedule.unattended_in_plain_words(host, environ={}) == [
        "No password is saved for it yet. Save it on this page."
    ]
    assert schedule.host_problems(host, environ={}) == [
        "h1: no password is saved for it yet: save it on its Manage page"
    ]
    assert schedule.host_problems(host, environ={}, typed=True) == []
    credentials.save_password(host, "pw")
    assert not schedule.needs_typed_password(host)
    assert schedule.host_problems(host, environ={}) == []
    assert schedule.unattended_password(host) == "pw"


def test_a_saved_passwords_file_put_back_with_wider_permissions_is_the_owner_s_again(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("CHECKER_HOME", str(tmp_path))
    credentials.save_password(saved_host(), "pw")
    stored = tmp_path / credentials.SAVED_FILE
    stored.chmod(0o644)  # as a backup tool might restore it
    assert credentials.saved_password(saved_host()) == "pw"
    assert stored.stat().st_mode & 0o777 == 0o600
