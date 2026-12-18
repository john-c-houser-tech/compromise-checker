"""A pacman package's own declarations of its files' modes and owners (the Arch and Omarchy plan,
A.6): what package.changed then doesn't report."""

from test_checks import of, run
from test_checks_live import snap

from checker import declared
from checker.snapshot import SnapshotBuilder

SYSTEMD = "/usr/lib/tmpfiles.d/systemd.conf"
POSTFIX = "/etc/postfix/postfix-files"


def packages(**validations):
    items = {f"{n} x86_64": {"manager": "pacman", "name": n} for n in validations}
    builds = {f"{n} x86_64": {"validation": v} for n, v in validations.items()}
    return items, builds


def judged(changes, files, **validations):
    items, builds = packages(**validations)
    live = {"declared_states": files, "package_builds": builds}
    return of(run([], snap(live, packages=items, package_changes=changes)), "package.changed")


JOURNAL = {
    "/var/log/journal": {
        "package": "systemd",
        "results": ["group", "mode"],
        "group": "systemd-journal",
        "expected_group": "root",
        "mode": "42755",
        "expected_mode": "40755",
    }
}
SYSTEMD_RULES = {
    SYSTEMD: {"package": "systemd", "lines": ["z /var/log/journal 2755 root systemd-journal - -"]}
}


def test_a_mode_and_group_systemd_s_tmpfiles_declares_are_no_change():
    assert judged(JOURNAL, SYSTEMD_RULES, systemd="pgp") == []
    # Without the declaration, or from a package built on the machine: reported.
    assert judged(JOURNAL, {}, systemd="pgp")
    assert judged(JOURNAL, SYSTEMD_RULES, systemd="none")
    # Another group than the one declared: reported.
    other = {k: {**v, "group": "wheel"} for k, v in JOURNAL.items()}
    assert judged(other, SYSTEMD_RULES, systemd="pgp")


POSTDROP = {
    "/usr/bin/postdrop": {
        "package": "postfix",
        "results": ["group", "mode"],
        "group": "postdrop",
        "expected_group": "root",
        "mode": "102755",
        "expected_mode": "100755",
    },
    "/var/spool/postfix/maildrop": {
        "package": "postfix",
        "results": ["group", "mode", "owner"],
        "owner": "postfix",
        "expected_owner": "root",
        "group": "postdrop",
        "expected_group": "root",
        "mode": "40730",
        "expected_mode": "40755",
    },
}
POSTFIX_TABLE = {
    POSTFIX: {
        "package": "postfix",
        "lines": [
            "$command_directory/postdrop:f:root:$setgid_group:2755:u",
            "$queue_directory/maildrop:d:$mail_owner:$setgid_group:730:uc",
        ],
    }
}


def test_postfix_s_own_table_explains_postdrop_s_set_group_id_and_its_queue():
    assert judged(POSTDROP, POSTFIX_TABLE, postfix="pgp") == []


def test_set_group_id_on_a_program_only_from_postfix_s_table_set_user_id_never():
    # The same mode from a tmpfiles rule: set-group-ID on a regular file isn't taken from one.
    rules = {SYSTEMD: {"package": "systemd", "lines": ["z /usr/bin/postdrop 2755 root postdrop"]}}
    assert judged({"/usr/bin/postdrop": POSTDROP["/usr/bin/postdrop"]}, rules, systemd="pgp")
    # Set-user-ID: never, whatever declares it.
    bash = {
        "/usr/bin/bash": {
            "package": "bash",
            "results": ["mode"],
            "mode": "104755",
            "expected_mode": "100755",
        }
    }
    table = {POSTFIX: {"package": "postfix", "lines": ["$command_directory/bash:f:root:-:4755"]}}
    assert judged(bash, table, postfix="pgp")
    assert judged(
        bash, {SYSTEMD: {"package": "systemd", "lines": ["z /usr/bin/bash 4755"]}}, systemd="pgp"
    )


def test_anything_but_mode_and_owner_is_reported_whatever_is_declared():
    changed = {k: {**v, "results": ["changed", "mode"]} for k, v in JOURNAL.items()}
    assert judged(changed, SYSTEMD_RULES, systemd="pgp")


def test_nginx_s_temporary_folders_may_belong_to_its_worker_account():
    proxy = {
        "/var/lib/nginx/proxy": {
            "package": "nginx",
            "results": ["owner"],
            "owner": "http",
            "expected_owner": "root",
        }
    }
    assert judged(proxy, {}, nginx="pgp") == []
    assert judged({p: {**i, "owner": "eve"} for p, i in proxy.items()}, {}, nginx="pgp")
    assert judged({"/var/lib/nginx/x": proxy["/var/lib/nginx/proxy"]}, {}, nginx="pgp")


def test_tmpfiles_lines_take_only_plain_paths_and_modes():
    found = declared.tmpfiles(
        [
            "d /run/x 0755 root root -",
            "Z /var/lib/y ~0700 y y",
            "z /run/log/journal/%m 2750 root systemd-journal",
            "L /etc/z - - - - /x",
            "d /run/w :0700 - -",
        ]
    )
    assert found["/run/x"][0].mode == 0o755 and found["/run/x"][0].user == "root"
    assert found["/var/lib/y"][0].mode is None and found["/var/lib/y"][0].below
    assert found["/run/w"][0].mode == 0o700
    assert "/run/log/journal/%m" not in found and "/etc/z" not in found
    # Z reaches what is under it.
    assert declared._applying(found, "/var/lib/y/a/b")


def test_the_snapshot_keeps_each_declaration_file_by_its_path():
    builder = SnapshotBuilder()
    builder._on_package_verify(
        "declared_state_file", {"path": SYSTEMD, "package": "systemd", "lines": ["z /x 0755", 7]}
    )
    builder._on_package_verify("declared_state_file", {"path": "relative", "lines": []})
    assert builder.live["declared_states"] == {
        SYSTEMD: {"package": "systemd", "lines": ["z /x 0755"]}
    }
    assert "package_changes" not in builder.sections
