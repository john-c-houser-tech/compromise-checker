"""The order of lines that were there at the baseline: sudoers, sshd's configuration, PAM
(checker/checks/line_order.py), and PAM files that others than root can write."""

import pytest
from test_checks import of, run
from test_snapshot import host_records, rec, snapshot_of_records, text_source

from checker.checks import Context, accounts, line_order, run_checks
from checker.snapshot import compare, pam_lines, sshd_lines, sudoers_lines


@pytest.mark.parametrize(
    ("before", "now", "turned"),
    [
        ("ab", "ab", []),
        ("ab", "ba", ["ba"]),
        ("abc", "axbyc", []),  # lines added between them
        ("abxc", "abc", []),  # one removed
        ("abc", "xcab", ["ca", "cb"]),
        ("abcd", "abdc", ["dc"]),
        ("", "ab", []),
    ],
)
def test_lines_in_another_order(before, now, turned):
    found = line_order.turned(list(before), list(now), str, lambda *_: True)
    assert ["".join(pair) for pair in found] == turned
    assert list(line_order.turned(list(before), list(now), str, lambda *_: False)) == []


def test_more_lines_than_are_compared_is_said(tmp_path):
    lines = [str(n) for n in range(50_000)]
    end = lines[:-2] + lines[:-3:-1]
    assert list(line_order.turned(lines, end, str, lambda *_: True)) == [("49999", "49998")]
    assert list(line_order.turned(lines, lines, str, lambda *_: True)) == []
    with pytest.raises(line_order.TooMany):
        list(line_order.turned(lines, lines[1:] + lines[:1], str, lambda *_: True))
    # An sshd_config made to take long.
    keys = "\n".join(f"key{n} 1\ninclude /{n}" for n in range(4000))
    old = seen(tmp_path, ("ssh", "/etc/ssh/sshd_config", keys))
    new = seen(tmp_path, ("ssh", "/etc/ssh/sshd_config", "\n".join(keys.split("\n")[::-1])))
    gaps: list[str] = []
    context = Context("web01", "b2", [], new, baseline_id="b0", baseline_snapshot=old,
                      since_baseline=compare(old, new), gaps=gaps)  # fmt: skip
    _, ran = run_checks(context)
    assert not [r for r in ran if r["status"].startswith("failed")]
    assert "/etc/ssh/sshd_config: too many lines moved to compare their order" in gaps


@pytest.mark.parametrize(
    ("before", "now", "moved"),
    [
        (
            "amy ALL=(ALL) NOPASSWD: ALL\namy ALL=(ALL) ALL",
            "amy ALL=(ALL) ALL\namy ALL=(ALL) NOPASSWD: ALL",
            True,
        ),
        # The same rule once more, at the end: nothing is added, and it now wins.
        (
            "a ALL=(ALL) NOPASSWD: ALL\na ALL=(ALL) ALL",
            "a ALL=(ALL) NOPASSWD: ALL\na ALL=(ALL) ALL\na ALL=(ALL) NOPASSWD: ALL",
            True,
        ),
        ("a ALL=ALL\na ALL=ALL\nb ALL=ALL", "a ALL=ALL\nb ALL=ALL", False),
        ("Defaults use_pty\nDefaults !use_pty", "Defaults !use_pty\nDefaults use_pty", True),
        ("Defaults use_pty\na ALL=ALL", "a ALL=ALL\nDefaults use_pty", False),
        ("User_Alias X=a\na ALL=ALL", "a ALL=ALL\nUser_Alias X=a", False),
        ("@includedir /etc/sudoers.d\na ALL=ALL", "a ALL=ALL\n@includedir /etc/sudoers.d", True),
        ("#includedir /etc/sudoers.d\nDefaults a", "Defaults a\n#includedir /etc/sudoers.d", True),
        ("# x\na ALL=ALL\nb ALL=ALL", "a ALL=ALL\n# x\nb ALL=ALL", False),
        ("#1000 ALL=ALL\nb ALL=ALL", "b ALL=ALL\n#1000 ALL=ALL", True),
        # Two that can't affect each other, and two that can.
        (
            "a ALL=(ALL) ALL\nb ALL=(ALL) NOPASSWD: ALL",
            "b ALL=(ALL) NOPASSWD: ALL\na ALL=(ALL) ALL",
            False,
        ),
        ("a ALL=NOPASSWD: /x\na ALL=NOPASSWD: /y", "a ALL=NOPASSWD: /y\na ALL=NOPASSWD: /x", False),
        ("a ALL=(ALL) /x\na ALL=(b) /x", "a ALL=(b) /x\na ALL=(ALL) /x", True),
        ("a ALL=ALL, !/x\na ALL=/x", "a ALL=/x\na ALL=ALL, !/x", True),
        ("a ALL=/x\na ALL=NOPASSWD: /x", "a ALL=NOPASSWD: /x\na ALL=/x", True),
        ("%w ALL=ALL\na ALL=NOPASSWD: ALL", "a ALL=NOPASSWD: ALL\n%w ALL=ALL", True),
        (
            "Defaults env_reset\nDefaults mail_badpass",
            "Defaults mail_badpass\nDefaults env_reset",
            False,
        ),
        (
            'Defaults env_keep += "A, B", use_pty\nDefaults:a !use_pty',
            'Defaults:a !use_pty\nDefaults env_keep += "A, B", use_pty',
            True,
        ),
        ("a ALL=/x\n@include /y", "@include /y\na ALL=/x", True),
    ],
)
def test_what_order_means_in_sudoers(before, now, moved):
    old, new = (sudoers_lines(text.split("\n")) for text in (before, now))
    assert bool(line_order.sudoers_moved(old, new)) is moved


SSHD = (
    "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nX11Forwarding no\nPort 22\nPort 23"
)


@pytest.mark.parametrize(
    ("before", "now", "moved"),
    [
        (
            "PermitRootLogin no\nPermitRootLogin yes",
            "PermitRootLogin yes\nPermitRootLogin no",
            ["permitrootlogin"],
        ),
        (
            "PermitRootLogin no\nPermitRootLogin yes",
            "PermitRootLogin yes\nPermitRootLogin no\nPermitRootLogin yes",
            ["permitrootlogin"],
        ),
        ("PermitRootLogin no\nX11Forwarding no", "X11Forwarding no\nPermitRootLogin no", []),
        ("Banner a\nBanner b", "Banner a\nBanner b\nBanner a", []),  # the first is the same
        ("Include /a\nPort 22", "Port 22\nInclude /a", []),
        # After `Match all`, a setting wins over those before it. And two names for one setting.
        (
            "PermitRootLogin no\nPermitRootLogin yes\nMatch all",
            "PermitRootLogin no\nMatch all\nPermitRootLogin yes",
            ["permitrootlogin"],
        ),
        ("Include /x\nMatch all", "Match all\nInclude /x", ["include"]),
        ("Match all\nMatch User a", "Match User a\nMatch all", []),
        (
            "KbdInteractiveAuthentication no\nChallengeResponseAuthentication yes",
            "ChallengeResponseAuthentication yes\nKbdInteractiveAuthentication no",
            ["kbdinteractiveauthentication"],
        ),
        (
            "Subsystem sftp internal-sftp\nSubsystem sftp /tmp/x",
            "Subsystem sftp /tmp/x\nSubsystem sftp internal-sftp",
            ["subsystem"],
        ),
        ("Subsystem sftp /a\nSubsystem b /b", "Subsystem b /b\nSubsystem sftp /a", []),
        (
            "Match User a\nX11Forwarding no\nMatch User b\nX11Forwarding no",
            "Match User b\nX11Forwarding no\nMatch User a\nX11Forwarding no",
            [],
        ),
        (
            "Port 22\nPort 23\nAllowUsers a\nAllowUsers b",
            "Port 23\nPort 22\nAllowUsers b\nAllowUsers a",
            [],
        ),
        ("Include /a\nInclude /b", "Include /b\nInclude /a", ["include"]),
        (
            "Match User a\nX11Forwarding no\nMatch User b\nX11Forwarding yes",
            "Match User b\nX11Forwarding yes\nMatch User a\nX11Forwarding no",
            ["x11forwarding"],
        ),
        (
            "Match User a\nX11Forwarding no\nMatch User b\nBanner x",
            "Match User b\nBanner x\nMatch User a\nX11Forwarding no",
            [],
        ),
    ],
)
def test_what_order_means_to_sshd(before, now, moved):
    old, new = ([list(x) for x in sshd_lines(text.split("\n"))] for text in (before, now))
    assert list(line_order.sshd_moved(old, new)) == moved


AUTH = "auth required pam_faillock.so\nauth sufficient pam_unix.so\nauth required pam_deny.so"


@pytest.mark.parametrize(
    ("path", "before", "now", "moved"),
    [
        (
            "/etc/pam.d/x",
            AUTH,
            "auth sufficient pam_unix.so\nauth required pam_faillock.so\nauth required pam_deny.so",
            True,
        ),
        (
            "/etc/pam.d/x",
            "auth required a.so\nsession required b.so",
            "session required b.so\nauth required a.so",
            False,
        ),
        (
            "/etc/pam.d/x",
            "-auth required a.so\nauth required b.so",
            "auth required b.so\n-auth required a.so",
            True,
        ),
        (
            "/etc/pam.d/x",
            "@include common-auth\nsession required b.so",
            "session required b.so\n@include common-auth",
            True,
        ),
        (
            "/etc/pam.conf",
            "x auth required a.so\ny auth required b.so",
            "y auth required b.so\nx auth required a.so",
            False,
        ),
        (
            "/etc/pam.conf",
            "x auth required a.so\nx session required b.so",
            "x session required b.so\nx auth required a.so",
            False,
        ),
        (
            "/etc/pam.conf",
            "x auth required a.so\nx auth required b.so",
            "x auth required b.so\nx auth required a.so",
            True,
        ),
    ],
)
def test_what_order_means_to_pam(path, before, now, moved):
    old, new = (pam_lines(text.split("\n")) for text in (before, now))
    assert bool(line_order.pam_moved(path, old, new)) is moved


def seen(tmp_path, *files, records=()):
    """The snapshot of a check in which the collector sent these files' text."""
    extra = list(records)
    for number, (module, path, text) in enumerate(files):
        extra += text_source(900 + number, module, path, text)
    return snapshot_of_records(host_records(extra=extra), tmp_path)


def found(check, old, new, previous=None):
    return of(
        run([], new, baseline=old, baseline_snapshot=old, previous=previous,
            previous_snapshot=previous),
        check,
    )  # fmt: skip


def test_two_sudo_rules_swapped(tmp_path):
    path = "/etc/sudoers.d/team"
    safe, free = "amy ALL=(ALL) ALL", "amy ALL=(ALL) NOPASSWD: ALL"
    old = seen(tmp_path, ("sudoers", path, f"{free}\n{safe}\n"))
    new = seen(tmp_path, ("sudoers", path, f"{safe}\n{free}\n"))
    [finding] = found("sudo.rules", old, new)
    assert (finding.band, finding.variant, finding.new) == ("high", "order", True)
    assert finding.entities == [f"path:{path}", "account:amy"]
    assert finding.evidence == [{"item": ["sudo_rules", f"{path}: {free}"]}]
    assert finding.summary.endswith(f"than at the baseline: {free}")
    assert found("sudo.rules", old, old) == []
    [finding] = found("sudo.rules", old, new, previous=new)
    assert finding.new is False  # the check before this one saw it too
    added = seen(tmp_path, ("sudoers", path, f"{free}\nbob ALL=(ALL) ALL\n{safe}\n"))
    assert [f.variant for f in found("sudo.rules", old, added)] == [None]  # only the new rule


def test_an_order_seen_before_isn_t_new_when_another_line_is_added(tmp_path):
    path, safe, free = "/etc/sudoers", "amy ALL=(ALL) ALL", "amy ALL=(ALL) NOPASSWD: ALL"
    old = seen(tmp_path, ("sudoers", path, f"{free}\n{safe}\n"))
    previous = seen(tmp_path, ("sudoers", path, f"{safe}\n{free}\n"))
    now = seen(tmp_path, ("sudoers", path, f"Defaults insults\n{safe}\n{free}\n"))
    [finding] = [f for f in found("sudo.rules", old, now, previous) if f.variant == "order"]
    assert finding.new is False


def test_sshd_settings_swapped(tmp_path):
    path = "/etc/ssh/sshd_config"
    old = seen(tmp_path, ("ssh", path, SSHD))
    lines = SSHD.split("\n")
    below = seen(tmp_path, ("ssh", path, "\n".join(lines[1:] + lines[:1])))
    [finding] = found("sshd.config", old, below)  # one for the Include, not one a setting
    assert (finding.band, finding.variant) == ("high", "authentication")
    assert "for permitrootlogin" in finding.summary and "include /etc/ssh" in finding.summary
    assert finding.evidence == [
        {"item": ["sshd_config", f"{path}: include /etc/ssh/sshd_config.d/*.conf"]}
    ]
    banner = "Match User a\nBanner x\nMatch User b\nBanner y\n"
    swapped = "Match User b\nBanner y\nMatch User a\nBanner x\n"
    [finding] = found(
        "sshd.config", seen(tmp_path, ("ssh", path, banner)), seen(tmp_path, ("ssh", path, swapped))
    )
    assert (finding.band, finding.variant) == ("medium", "other")
    [evidence] = finding.evidence
    assert evidence["item"][1] in old.sections["sshd_config"].items | {
        f"{path} [Match User a]: banner x": 1, f"{path} [Match User b]: banner y": 1
    }  # fmt: skip


def test_pam_lines_swapped(tmp_path, monkeypatch):
    path = "/etc/pam.d/common-auth"
    lines = AUTH.split("\n")
    old = seen(tmp_path, ("pam", path, AUTH))
    new = seen(tmp_path, ("pam", path, "\n".join([lines[1], lines[0], lines[2]])))
    [finding] = found("pam.changes", old, new)
    assert (finding.band, finding.variant) == ("high", "order")
    assert "PAM takes its lines in turn" in finding.summary
    # The signed package's own file, which an update brought: part of that update.
    monkeypatch.setattr(accounts, "config_result", lambda *a: {"package": "pam", "version": "2"})
    monkeypatch.setattr(accounts, "explains", lambda result, how: True)
    [finding] = found("pam.changes", old, new)
    assert (finding.band, finding.variant) == ("low", "package_update")
    runs = "auth required pam_exec.so /x\n"
    old = seen(tmp_path, ("pam", path, AUTH + "\n" + runs))
    new = seen(tmp_path, ("pam", path, runs + AUTH))
    assert "order" in {f.variant for f in found("pam.changes", old, new)}  # it runs a program


@pytest.mark.parametrize(
    ("facts", "why"),
    [
        ({"mode": "0644"}, None),
        ({"mode": "0664"}, None),  # root's own group
        ({"mode": "0664", "gid": 1000}, "group 1000 can write it (mode 0664)"),
        ({"mode": "0646"}, "anyone can write it (mode 0646)"),
        ({"mode": "0444", "uid": 1000}, "it belongs to UID 1000"),
        ({"mode": "0777", "type": "l"}, None),
    ],
)
def test_a_pam_file_that_others_can_write(tmp_path, facts, why):
    path = "/etc/pam.d/sshd"
    record = {"path": path, "type": "-", "uid": 0, "gid": 0, "size": 1} | facts
    snapshot = seen(tmp_path, records=[rec("pam", "file", **record)])
    findings = [f for f in of(run([], snapshot), "pam.changes") if f.variant == "writable"]
    assert [(f.band, f.summary) for f in findings] == ([("high", f"{path}: {why}")] if why else [])


def test_a_pam_file_by_an_access_list_a_link_or_its_folder(tmp_path):
    def why(*records):
        found = of(run([], seen(tmp_path, records=records)), "pam.changes")
        return [(f.band, f.summary) for f in found if f.variant == "writable"]

    root = {"uid": 0, "gid": 0}
    shared = rec("pam", "file", path="/etc/pam.d/su", type="-", mode="0664", size=1, **root)
    assert why(shared) == []
    assert why(shared, rec("pam", "access_lists", paths=["/etc/pam.d/su"])) == [
        ("high", "/etc/pam.d/su: an access list can let others write it (mode 0664)")
    ]
    led = rec("pam", "file", path="/etc/security/su", type="-", mode="0666", size=1, **root)
    assert [w[0] for w in why(led)] == ["high"]
    module = rec("pam", "module_file", path="/usr/lib/security/x.so", type="-", mode="0666", **root)
    assert why(module) == []  # a module's own findings say so
    folder = {"path": "/etc/pam.d", "mode": "0777", "access_list": False, **root}
    assert why(rec("pam", "pam_folder", **folder)) == [
        ("high", "/etc/pam.d: anyone can write it (mode 0777)")
    ]
    assert why(rec("pam", "pam_folder", **folder | {"mode": "0755"})) == []


@pytest.mark.parametrize(
    "line",
    ["Defaults:bob !authenticate", "Defaults: bob !authenticate", 'Defaults:"bob x" !authenticate',
     "Defaults:bob, amy !authenticate", "Defaults:bob , amy !authenticate",
     "Defaults@h1,h2 !authenticate", "Defaults\t!authenticate"],
)  # fmt: skip
def test_whom_a_defaults_line_is_for_isn_t_its_setting(line):
    general = "Defaults authenticate"
    assert line_order.sudoers_moved([general, line], [line, general]) == [general]
    assert line_order.sudoers_moved(["Defaults bob", line], [line, "Defaults bob"]) == []


def test_a_rule_for_several_accounts_written_with_spaces():
    lines = ["bob , alice ALL=(ALL) NOPASSWD: ALL", "alice ALL=(ALL) ALL"]
    assert line_order.sudoers_moved(lines, lines[::-1]) == [lines[0]]


def test_one_of_two_equal_pam_lines_moved():
    a, b, c = (f"auth required pam_{x}.so" for x in "abc")
    assert line_order.pam_moved("/etc/pam.d/x", [b, a, b, c], [b, a, c, b]) == [c]
    assert line_order.pam_moved("/etc/pam.d/x", [b, a, b, c], [b, a, b, c]) == []


def test_a_pam_line_there_fewer_times_than_before():
    """Its turn changed, though every line the baseline had is still there."""
    a, b = "auth required pam_a.so", "auth sufficient pam_b.so"
    assert line_order.pam_moved("/etc/pam.d/x", [b, a, b], [b, a]) == [b]
    assert line_order.pam_moved("/etc/pam.d/x", [b, a], [b, a, b]) == [b]


def test_equal_pam_lines_that_stayed_aren_t_named():
    """Only the account lines around them changed places."""
    a, b = "auth required pam_a.so", "auth required pam_b.so"
    p, q = "account required pam_p.so", "account required pam_q.so"
    assert line_order.pam_moved("/etc/pam.d/x", [p, b, a, b, q], [q, b, a, b, p]) == [q]


def test_long_lines_are_read_once_each():
    import time

    lines = [f"Defaults:u{n} " + ",".join(f"s{n}_{i}" for i in range(300)) for n in range(400)]
    started = time.monotonic()
    assert line_order.sudoers_moved(lines, lines[::-1]) == []
    assert time.monotonic() - started < 10
