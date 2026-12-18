"""A pacman package's own declarations of its files' modes and owners (the Arch and Omarchy plan,
A.6): what package.changed then doesn't report, and what it still does."""

from test_checks import of, run
from test_checks_live import snap

from checker import declared
from checker.snapshot import SnapshotBuilder

SYSTEMD = "/usr/lib/tmpfiles.d/systemd.conf"
POSTFIX = "/etc/postfix/postfix-files"
ACCOUNTS = {"root": {"uid": 0}, "postfix": {"uid": 73}, "http": {"uid": 33}, "eve": {"uid": 1000}}
GROUPS = {"root": {"gid": 0}, "postdrop": {"gid": 75}, "systemd-journal": {"gid": 190}}


def judged(changes, files, accounts=None, **validations):
    items = {f"{n} x86_64": {"manager": "pacman", "name": n} for n in validations}
    builds = {f"{n} x86_64": {"validation": v} for n, v in validations.items()}
    live = {"declared_states": files, "package_builds": builds}
    snapshot = snap(
        live,
        packages=items,
        package_changes=changes,
        accounts=accounts or ACCOUNTS,
        groups=GROUPS,
    )
    return of(run([], snapshot), "package.changed")


def change(package, results, now_mode, uid=0, gid=0, expected_mode=None):
    item = {"package": package, "results": results, "now_mode": now_mode, "uid": uid, "gid": gid}
    if "mode" in results:
        item |= {"mode": now_mode, "expected_mode": expected_mode}
    return item


JOURNAL = {"/var/log/journal": change("systemd", ["group", "mode"], "42755", 0, 190, "40755")}
RULES = {SYSTEMD: {"package": "systemd", "lines": ["z /var/log/journal 2755 root systemd-journal"]}}


def test_a_mode_and_group_systemd_s_tmpfiles_declares_are_no_change():
    assert judged(JOURNAL, RULES, systemd="pgp") == []
    # Without the declaration, or from a package built on the machine: reported.
    assert judged(JOURNAL, {}, systemd="pgp")
    assert judged(JOURNAL, RULES, systemd="none")
    # Another group than the one declared, by number: reported.
    assert judged(
        {"/var/log/journal": {**JOURNAL["/var/log/journal"], "gid": 0}}, RULES, systemd="pgp"
    )
    # From a collector before the file's whole state was sent: reported.
    old = {k: {f: v for f, v in i.items() if f != "now_mode"} for k, i in JOURNAL.items()}
    assert judged(old, RULES, systemd="pgp")


POSTDROP = change("postfix", ["group", "mode"], "102755", 0, 75, "100755")
MAILDROP = change("postfix", ["group", "mode", "owner"], "40730", 73, 75, "40755")
TABLE = {
    POSTFIX: {
        "package": "postfix",
        "lines": [
            "$command_directory/postdrop:f:root:$setgid_group:2755:u",
            "$queue_directory/maildrop:d:$mail_owner:$setgid_group:730:uc",
        ],
    }
}


def test_postfix_s_own_table_explains_postdrop_s_set_group_id_and_its_queue():
    changes = {"/usr/bin/postdrop": POSTDROP, "/var/spool/postfix/maildrop": MAILDROP}
    assert judged(changes, TABLE, postfix="pgp") == []


def test_one_declaration_must_match_the_whole_state():
    # postdrop made set-group-ID with its group left as root: only the mode differs, and the
    # table's 2755 alone would match it. Its group isn't postdrop's: reported.
    gid_0 = change("postfix", ["mode"], "102755", 0, 0, "100755")
    assert judged({"/usr/bin/postdrop": gid_0}, TABLE, postfix="pgp")
    # Mode from one line, owner from another: no one line says both.
    split = {
        SYSTEMD: {
            "package": "systemd",
            "lines": ["z /var/lib/x 0777 root root", "z /var/lib/x 0700 eve root"],
        }
    }
    lax = change("systemd", ["mode", "owner"], "40777", 1000, 0, "40755")
    assert judged({"/var/lib/x": lax}, split, systemd="pgp")


def test_only_the_first_tmpfiles_line_for_a_path_counts():
    rules = {
        "/usr/lib/tmpfiles.d/a.conf": {"package": "systemd", "lines": ["z /var/lib/x 0700"]},
        "/usr/lib/tmpfiles.d/b.conf": {"package": "systemd", "lines": ["z /var/lib/x 0777"]},
    }
    lax = change("systemd", ["mode"], "40777", expected_mode="40755")
    assert judged({"/var/lib/x": lax}, rules, systemd="pgp")


def test_a_package_explains_only_its_own_files():
    # A repository's package (an unsigned repository added by root, say) declaring sudo's folder.
    evil = {
        "/usr/lib/tmpfiles.d/evil.conf": {
            "package": "evil",
            "lines": ["z /etc/sudoers.d 0777 eve -"],
        }
    }
    sudoers = change("sudo", ["mode", "owner"], "40777", 1000, 0, "40750")
    assert judged({"/etc/sudoers.d": sudoers}, evil, evil="sha256", sudo="pgp")


def test_z_reaches_only_below_a_deep_enough_path():
    ls = change("coreutils", ["mode", "owner"], "100777", 1000, 0, "100755")
    for top in ("/", "/usr", "/usr/bin"):
        rules = {SYSTEMD: {"package": "coreutils", "lines": [f"Z {top} 0777 eve -"]}}
        assert judged({"/usr/bin/ls": ls}, rules, coreutils="pgp"), top
    deep = {SYSTEMD: {"package": "systemd", "lines": ["Z /var/lib/systemd/x 0700 eve -"]}}
    below = change("systemd", ["mode", "owner"], "100700", 1000, 0, "100644")
    assert judged({"/var/lib/systemd/x/a/b": below}, deep, systemd="pgp") == []


def test_set_group_id_on_a_program_only_from_postfix_s_table_set_user_id_never():
    rules = {SYSTEMD: {"package": "postfix", "lines": ["z /usr/bin/postdrop 2755 root postdrop"]}}
    assert judged({"/usr/bin/postdrop": POSTDROP}, rules, postfix="pgp")
    bash = change("postfix", ["mode"], "104755", expected_mode="100755")
    table = {POSTFIX: {"package": "postfix", "lines": ["$command_directory/bash:f:root:-:4755"]}}
    assert judged({"/usr/bin/bash": bash}, table, postfix="pgp")


def test_an_owner_named_twice_explains_nothing():
    accounts = {**ACCOUNTS, "postfix": {"uid": 1000}, "postfix #2": {"uid": 73}}
    table = {
        POSTFIX: {"package": "postfix", "lines": ["$queue_directory/maildrop:d:$mail_owner:-:-:uc"]}
    }
    owned = {"/var/spool/postfix/maildrop": change("postfix", ["owner"], "40730", 73, 75)}
    assert judged(owned, table, postfix="pgp") == []
    # Root added a "postfix" line with eve's number before the real one.
    eves = {"/var/spool/postfix/maildrop": change("postfix", ["owner"], "40730", 1000, 75)}
    assert judged(eves, table, accounts, postfix="pgp")


def test_anything_but_mode_and_owner_is_reported_whatever_is_declared():
    changed = {k: {**v, "results": ["changed", "mode"]} for k, v in JOURNAL.items()}
    assert judged(changed, RULES, systemd="pgp")


def test_nginx_s_temporary_folders_may_belong_to_its_worker_account():
    proxy = {"/var/lib/nginx/proxy": change("nginx", ["owner"], "40700", 33, 0)}
    assert judged(proxy, {}, nginx="pgp") == []
    assert judged(proxy, {}, nginx="none")  # built on the machine
    assert judged({p: {**i, "uid": 1000} for p, i in proxy.items()}, {}, nginx="pgp")
    assert judged({"/var/lib/nginx/x": proxy["/var/lib/nginx/proxy"]}, {}, nginx="pgp")


def test_tmpfiles_lines_take_only_plain_paths_and_modes():
    found = dict(
        declared.tmpfiles(
            [
                "d /run/x 0755 root root -",
                "Z /var/lib/y ~0700 y y",
                "z /run/log/journal/%m 2750 root systemd-journal",
                "L /etc/z - - - - /x",
                "d /run/w :0700 :w -",
                "z /var/../etc/shadow 0777",
            ],
            "p",
        )
    )
    assert found["/run/x"].mode == 0o755 and found["/run/x"].user == "root"
    assert found["/var/lib/y"].mode is None and found["/var/lib/y"].below
    assert found["/run/w"].mode == 0o700 and found["/run/w"].user == "w"
    assert set(found) == {"/run/x", "/var/lib/y", "/run/w"}


def test_the_snapshot_keeps_each_declaration_file_by_its_path():
    builder = SnapshotBuilder()
    on = builder._on_package_verify
    on(
        "declared_state_file",
        {"path": SYSTEMD, "package": "systemd", "lines": ["z /x 0755", 7, "x" * 600]},
    )
    on("declared_state_file", {"path": "relative", "package": "p", "lines": []})
    on("declared_state_file", {"path": "/usr/lib/tmpfiles.d/a.conf", "package": 5, "lines": []})
    on("declared_state_file", {"path": "/usr/lib/tmpfiles.d/b.conf", "package": "p", "lines": "z"})
    assert builder.live["declared_states"] == {
        SYSTEMD: {"package": "systemd", "lines": ["z /x 0755"]}
    }
    assert "package_changes" not in builder.sections
