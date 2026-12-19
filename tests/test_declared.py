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
    # nginx leaves the group: a group changed too is reported (Copilot, #426).
    both = {"/var/lib/nginx/proxy": change("nginx", ["group", "owner"], "40700", 33, 33)}
    assert judged(both, {}, nginx="pgp")
    assert judged(proxy, {}, nginx="none")  # built on the machine
    assert judged({p: {**i, "uid": 1000} for p, i in proxy.items()}, {}, nginx="pgp")
    assert judged({"/var/lib/nginx/x": proxy["/var/lib/nginx/proxy"]}, {}, nginx="pgp")


def test_tmpfiles_lines_take_only_plain_unconditional_states():
    def line(text, package="p"):
        return declared.tmpfiles_line(text, package)

    where, d = line("d /run/x 0755 root root -")
    assert (where, d.mode, d.user, d.package) == ("/run/x", 0o755, "root", "p")
    assert line("Z /var/lib/y 0700 y y")[1].below
    # Blockers: they take the path but explain nothing.
    for text in (
        "Z /var/lib/y ~0700 y y",  # a mask on what is there
        "d /run/w :0700 - -",  # only when creating it (Copilot, #426)
        "d /run/w 0700 :w -",
        "z /var/lib/demo - - -",  # sets nothing
        "L /etc/z - - - - /x",
        "z /var/../etc/shadow 0777",
    ):
        assert line(text)[1] is declared.BLOCKER, text
    assert line("z /var/lib/x 0700", None)[1] is declared.BLOCKER  # not a repository's package
    assert line("a+ /var/log/journal - - - - group:adm:r-x") is None  # ACLs are kept apart


def judge_rules(lines_by_file, item, path="/var/lib/x/private", **validations):
    files = {f: {"package": "systemd", "lines": lines} for f, lines in lines_by_file.items()}
    return judged({path: item}, files, **validations or {"systemd": "pgp"})


OPENED = change("systemd", ["mode"], "40777", expected_mode="40700")


def test_a_rule_that_sets_nothing_still_takes_its_path():
    rules = {SYSTEMD: ["z /var/lib/x/private - - -", "z /var/lib/x/private 0777 root root"]}
    assert judge_rules(rules, OPENED)
    rules = {SYSTEMD: ["d /var/lib/x/private :0777 root root"]}  # only when creating it
    assert judge_rules(rules, OPENED)


def test_the_nearest_rule_wins_over_a_folder_s_z():
    rules = {SYSTEMD: ["Z /var/lib/x 0777 root root", "z /var/lib/x/private 0700 root root"]}
    assert judge_rules(rules, OPENED)
    # With no rule of its own, the folder's Z is the one in force.
    assert judge_rules({SYSTEMD: ["Z /var/lib/x 0777 root root"]}, OPENED) == []


def test_an_earlier_or_unreadable_file_of_the_administrator_s_takes_the_path():
    local = "/etc/tmpfiles.d/00-local.conf"
    files = {
        local: {"package": None, "lines": ["z /var/lib/x/private"]},  # type and path only
        SYSTEMD: {"package": "systemd", "lines": ["z /var/lib/x/private 0777 root root"]},
    }
    assert judged({"/var/lib/x/private": OPENED}, files, systemd="pgp")
    # The same name in /etc hides the package's file altogether.
    files = {
        "/etc/tmpfiles.d/systemd.conf": {"package": None, "lines": []},
        SYSTEMD: {"package": "systemd", "lines": ["z /var/lib/x/private 0777 root root"]},
    }
    assert judged({"/var/lib/x/private": OPENED}, files, systemd="pgp")
    # One that couldn't be read could say anything: nothing from tmpfiles is explained.
    files = {
        "/etc/tmpfiles.d/zz.conf": {"package": None, "unreadable": "refused"},
        SYSTEMD: {"package": "systemd", "lines": ["z /var/lib/x/private 0777 root root"]},
    }
    assert judged({"/var/lib/x/private": OPENED}, files, systemd="pgp")
    # A line with a specifier or glob takes whatever it could name.
    files = {
        "/etc/tmpfiles.d/00-local.conf": {"package": None, "lines": ["z /var/lib/%m/private"]},
        SYSTEMD: {"package": "systemd", "lines": ["z /var/lib/x/private 0777 root root"]},
    }
    assert judged({"/var/lib/x/private": OPENED}, files, systemd="pgp")
    # A later file of the administrator's doesn't.
    files = {
        "/etc/tmpfiles.d/zz.conf": {"package": None, "lines": ["z /var/lib/x/private"]},
        SYSTEMD: {"package": "systemd", "lines": ["z /var/lib/x/private 0777 root root"]},
    }
    assert judged({"/var/lib/x/private": OPENED}, files, systemd="pgp") == []


def test_the_snapshot_keeps_each_declaration_file_by_its_path():
    builder = SnapshotBuilder()
    on = builder._on_package_verify
    on("declared_state_file", {"path": SYSTEMD, "package": "systemd", "lines": ["z /x 0755"]})
    on("declared_state_file", {"path": "relative", "package": "p", "lines": []})
    on("declared_state_file", {"path": "/etc/tmpfiles.d/a.conf", "lines": ["z /y"]})
    on("declared_state_file", {"path": "/etc/tmpfiles.d/b.conf", "lines": "z"})
    on("declared_state_file", {"path": "/etc/tmpfiles.d/c.conf", "lines": ["z /x", 7]})
    on("declared_state_file", {"path": "/etc/tmpfiles.d/d.conf", "unreadable": "refused"})
    states = builder.live["declared_states"]
    assert states[SYSTEMD] == {"package": "systemd", "lines": ["z /x 0755"]}
    assert states["/etc/tmpfiles.d/a.conf"] == {"package": None, "lines": ["z /y"]}
    for name in "bcd":
        assert "lines" not in states[f"/etc/tmpfiles.d/{name}.conf"], name
    assert "relative" not in states and "package_changes" not in builder.sections


def test_a_quoted_or_escaped_path_leaves_tmpfiles_explaining_nothing():
    for path in ('"/var/lib/x/private"', "/var/lib/x/\\x70rivate"):
        files = {
            "/etc/tmpfiles.d/00-local.conf": {"package": None, "lines": [f"z {path}"]},
            SYSTEMD: {"package": "systemd", "lines": ["z /var/lib/x/private 0777 root root"]},
        }
        assert judged({"/var/lib/x/private": OPENED}, files, systemd="pgp"), path


def test_arch_s_postfix_tmpfiles_line_gives_set_group_id_when_postfix_s_table_agrees():
    # Arch's postfix ships both: its tmpfiles line is the one in force (A.6's detection proof).
    rules = {
        "/usr/lib/tmpfiles.d/postfix.conf": {
            "package": "postfix",
            "lines": ["z /usr/bin/postdrop 2755 root postdrop"],
        },
        **TABLE,
    }
    assert judged({"/usr/bin/postdrop": POSTDROP}, rules, postfix="pgp") == []
    # The table says otherwise (or nothing): the tmpfiles line alone gives no set-group-ID.
    other = {POSTFIX: {"package": "postfix", "lines": ["$command_directory/postdrop:f:root:-:755"]}}
    assert judged({"/usr/bin/postdrop": POSTDROP}, {**rules, **other}, postfix="pgp")
    alone = {"/usr/lib/tmpfiles.d/postfix.conf": rules["/usr/lib/tmpfiles.d/postfix.conf"]}
    assert judged({"/usr/bin/postdrop": POSTDROP}, alone, postfix="pgp")


def test_postfix_s_table_confirms_set_group_id_only_on_postfix_s_own_files():
    rules = {
        "/usr/lib/tmpfiles.d/postfix.conf": {
            "package": "postfix",
            "lines": ["z /usr/bin/postdrop 2755 root postdrop"],
        },
        **TABLE,
    }
    # Another package's file at that path, with its own line saying the same: reported.
    theirs = {
        "/usr/lib/tmpfiles.d/foo.conf": {
            "package": "foo",
            "lines": rules["/usr/lib/tmpfiles.d/postfix.conf"]["lines"],
        },
        **TABLE,
    }
    foo = {**POSTDROP, "package": "foo"}
    assert judged({"/usr/bin/postdrop": foo}, theirs, foo="pgp", postfix="pgp")
    # postfix built on the machine: its line and its table explain nothing.
    assert judged({"/usr/bin/postdrop": POSTDROP}, rules, postfix="none")


def test_a_table_line_without_a_group_never_gives_set_group_id():
    # Copilot, #427: the table's own line, in force, must not confirm itself.
    no_group = {
        POSTFIX: {"package": "postfix", "lines": ["$command_directory/postdrop:f:root:-:2755:u"]}
    }
    root_group = change("postfix", ["mode"], "102755", 0, 0, "100755")
    assert judged({"/usr/bin/postdrop": root_group}, no_group, postfix="pgp")
