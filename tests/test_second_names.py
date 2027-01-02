"""An edit of a start-up, cron, hook or unit file, also behind a link, and also of one the
collector doesn't read because it has a second name (a hard link could be any file): from the
collection to the finding (plans/systemd-folders-2026-12-26.md)."""

import importlib.util
import io
import json
import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pyrage
import pytest
from pyrage import x25519

from checker.bundle import walk_bundle
from checker.checks import Context, run_checks
from checker.checks.persistence import NAMED_FILES, NEW_UNIT_PLACES
from checker.snapshot import SnapshotBuilder, compare

SPEC = importlib.util.spec_from_file_location(
    "collector_for_second_names", Path(__file__).parents[1] / "checker/collector/collector.py"
)
IDENTITY = x25519.Identity.generate()


def collected(root, path, older=False):
    collector = importlib.util.module_from_spec(SPEC)
    SPEC.loader.exec_module(collector)
    collector.ROOT = str(root)
    collector.lower_priority = lambda: {"nice": None, "io": "unchanged"}
    if older:  # as before 0.3.12
        collector.record_unsent_file = collector.record_behind_folder = lambda *_: None
        collector.unit_link_facts = lambda *_: None
        real = collector.followed_link_facts
        collector.followed_link_facts = lambda *a, system: system or real(*a, system=system)
    out = io.BytesIO()
    settings = {
        "protocol": 1, "run_id": "t", "modules": ["cron", "systemd", "startup", "hooks"],
        "since": (datetime.now(UTC) - timedelta(days=1)).isoformat(),
        "limits": {"overall_seconds": 60, "module_seconds": 60, "source_bytes": 1 << 20},
    }  # fmt: skip
    collector.main(json.dumps(settings), out=out)
    path.write_bytes(pyrage.encrypt(out.getvalue(), [IDENTITY.to_public()]))
    builder = SnapshotBuilder()
    walk_bundle(path, IDENTITY, builder)
    snapshot = builder.finish()
    if older:
        for scope in ("home_startup_scope", "systemd_scope"):
            del snapshot.live[scope]["links"]
    return snapshot


def findings(before, new, since=None):
    context = Context(
        host="h", bundle_id="b", events=[], snapshot=new, baseline_id="a",
        since_baseline=compare(before, new), baseline_snapshot=before,
        baseline_time=since or datetime.now(UTC).isoformat(),
    )  # fmt: skip
    found = run_checks(context)[0]
    return [f for f in found if f.check.startswith("persistence.")], context


def changes(before, new, since=None):
    return [f for f in findings(before, new, since)[0] if f.check == "persistence.changes"]


# Files the collector looks for by name, not by listing a folder.
NAMED = (
    "etc/crontab", "etc/rc.local", "etc/profile", "etc/ld.so.preload", "etc/apt/apt.conf",
    "etc/pacman.conf", "etc/systemd/system.conf",
)  # fmt: skip


def band(where):
    return "high" if where == "etc/ld.so.preload" else "medium"


@pytest.mark.parametrize("second_name", [False, True])
@pytest.mark.parametrize(
    ("where", "leads_to"),
    [
        ("home/jch/.profile", None),
        ("home/jch/.bashrc", "home/jch/d/rc"),
        ("home/jch/.config/autostart/a.desktop", "home/jch/d/a"),
        ("home/jch/.local/bin/a", "home/jch/d/a"),
        ("home/jch/.config/systemd/user/a.service", "home/jch/d/a"),
        ("etc/systemd/system/a.service", "opt/a"),
        ("etc/profile.d/a.sh", None),
        ("etc/profile.d/a.sh", "opt/a"),
        ("etc/cron.daily/a", "opt/a"),
        ("var/spool/cron/root", "opt/a"),
        ("etc/cron.daily/a", "etc/cron.d/x/y/a"),  # deeper than the walk of cron.d goes
        ("etc/pacman.d/hooks/a.hook", "opt/a.hook"),
        ("etc/apt/apt.conf.d/a", "opt/a"),
        ("etc/cron.daily/a", None),
        ("etc/apt/apt.conf.d/a", None),
        *((where, to) for where in NAMED for to in (None, "opt/a")),
    ],
)
def test_an_edit_is_reported_whether_or_not_the_file_is_read(
    tmp_path, where, leads_to, second_name
):
    root = tmp_path / "root"
    file = root / where
    file.parent.mkdir(parents=True)
    (root / "home/jch").mkdir(parents=True, exist_ok=True)
    (root / "etc").mkdir(exist_ok=True)
    (root / "etc/passwd").write_text("jch:x:1000:1000::/home/jch:/bin/sh\n")
    if leads_to:
        os.symlink("/" + leads_to, file)
        file = root / leads_to
        file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text("a\n")
    if second_name:
        os.link(file, root / "second")
    before = collected(root, tmp_path / "1")

    assert changes(before, collected(root, tmp_path / "2")) == []
    time.sleep(0.02)  # a later change time, on a file system that keeps them coarsely too
    file.write_text("b\n")
    [found] = changes(before, collected(root, tmp_path / "3"))
    assert found.band == band(where)
    assert where in found.summary


def server(tmp_path):
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "opt/d").mkdir(parents=True)
    (root / "etc/passwd").write_text("jch:x:1000:1000::/home/jch:/bin/sh\n")
    (root / "opt/a").write_text("a\n")
    return root


@pytest.mark.parametrize("where", NAMED)
def test_a_new_named_file_with_a_second_name_is_reported(tmp_path, where):
    root = server(tmp_path)
    before = collected(root, tmp_path / "1")
    (root / where).parent.mkdir(parents=True, exist_ok=True)
    os.link(root / "opt/a", root / where)
    now = collected(root, tmp_path / "2")
    [found] = changes(before, now)
    assert found.band == band(where) and found.title.startswith("A new ") and where in found.summary
    preload = [f.band for f in findings(before, now)[0] if f.check == "persistence.ld_preload"]
    assert preload == (["critical"] if where == "etc/ld.so.preload" else [])


@pytest.mark.parametrize("linked", [False, True])
def test_a_named_file_that_gets_a_second_name_and_an_edit(tmp_path, linked):
    root = server(tmp_path)
    file = root / "etc/crontab"
    if linked:
        os.symlink("/opt/a", file)
        file = root / "opt/a"
    else:
        file.write_text("a\n")
    before = collected(root, tmp_path / "1")
    time.sleep(0.02)
    os.link(file, root / "second")
    file.write_text("b\n")
    [found] = changes(before, collected(root, tmp_path / "2"))
    assert found.band == "medium" and "etc/crontab" in found.summary


@pytest.mark.parametrize("linked", [False, True])
@pytest.mark.parametrize("where", ["etc/crontab", "etc/ld.so.preload", "etc/systemd/user.conf"])
def test_a_named_file_an_older_baseline_only_said_it_couldn_t_read(tmp_path, where, linked):
    root = server(tmp_path)
    (root / where).parent.mkdir(parents=True, exist_ok=True)
    if linked:
        os.symlink("/opt/a", root / where)
    else:
        os.link(root / "opt/a", root / where)
    before = collected(root, tmp_path / "1", older=True)
    since, now = datetime.now(UTC).isoformat(), collected(root, tmp_path / "2")
    assert changes(before, now, since) == []
    [note] = [g for g in findings(before, now, since)[1].gaps if "didn't look for" in g]
    assert "/" + where in note
    time.sleep(0.02)
    (root / "opt/a").write_text("b\n")
    [found] = changes(before, collected(root, tmp_path / "3"), since)
    assert found.band == band(where) and where in found.summary


def test_a_named_link_moved_to_an_older_file_since_an_older_baseline(tmp_path):
    root = server(tmp_path)
    (root / "opt/d/x").write_text("other\n")
    (root / "opt/e").mkdir()
    (root / "opt/e/x").write_text("a\n")
    os.symlink("/opt/e", root / "opt/current")
    os.symlink("/opt/current/x", root / "etc/crontab")
    before = collected(root, tmp_path / "1", older=True)
    since = datetime.now(UTC).isoformat()
    (root / "opt/current").unlink()
    os.symlink("/opt/d", root / "opt/current")
    [found] = changes(before, collected(root, tmp_path / "2"), since)
    assert found.band == "medium" and "etc/crontab" in found.summary


@pytest.mark.parametrize(
    "where",
    ["etc/pacman.d/hooks/a.hook", "etc/cron.daily/a", "etc/systemd/system/a.service",
     "var/spool/cron/root", "home/jch/.config/autostart/a.desktop"],
)  # fmt: skip
def test_a_link_in_a_folder_against_an_older_baseline(tmp_path, where):
    root = server(tmp_path)
    (root / where).parent.mkdir(parents=True)
    os.symlink("/opt/a", root / where)
    before = collected(root, tmp_path / "1", older=True)
    since = datetime.now(UTC).isoformat()
    assert changes(before, collected(root, tmp_path / "2"), since) == []
    time.sleep(0.02)
    (root / "opt/a").write_text("b\n")
    [found] = changes(before, collected(root, tmp_path / "3"), since)
    assert found.band == "medium" and where in found.summary


def test_an_old_file_moved_behind_a_link_is_no_first_look(tmp_path):
    """Renaming a folder leaves its files' change times: only the collector that made the
    baseline says whether it looked."""
    root = server(tmp_path)
    for name in ("cron.daily", "alt", "prep"):
        (root / "etc" / name).mkdir()
    os.symlink("/opt/later/x", root / "etc/crontab")  # leads to nothing yet
    os.symlink("/etc/alt/p", root / "etc/profile")  # read as text
    os.symlink("/opt/l", root / "etc/cron.daily/a")  # a loop
    os.symlink("/opt/l", root / "opt/l")
    (root / "opt/d/x").write_text("x\n")
    (root / "etc/alt/p").write_text("a\n")
    (root / "etc/prep/p").write_text("b\n")
    os.link(root / "etc/prep/p", root / "second")
    before = collected(root, tmp_path / "1")
    del before.live["systemd_scope"]  # as if that module had failed: the other one says it too
    since = datetime.now(UTC).isoformat()
    (root / "opt/d").rename(root / "opt/later")
    (root / "etc/alt").rename(root / "etc/was")
    (root / "etc/prep").rename(root / "etc/alt")
    (root / "opt/l").unlink()
    os.symlink("/opt/a", root / "opt/l")
    found = changes(before, collected(root, tmp_path / "2"), since)
    assert {(f.band, f.entities[0]) for f in found} == {
        ("medium", f"path:/etc/{name}") for name in ("crontab", "profile", "cron.daily/a")
    }


@pytest.mark.parametrize("older", [False, True])
def test_a_link_to_nothing_doesn_t_excuse_what_is_planted_there(tmp_path, older):
    root = server(tmp_path)
    (root / "etc/systemd/system").mkdir(parents=True)
    os.symlink("/etc/systemd/system/ssh.service.d/o.conf", root / "etc/systemd/user.conf")
    (root / "opt/d/o.conf").write_text("[Service]\nExecStartPre=/x\n")
    before = collected(root, tmp_path / "1", older)
    since = datetime.now(UTC).isoformat()
    (root / "opt/d").rename(root / "etc/systemd/system/ssh.service.d")
    [found] = changes(before, collected(root, tmp_path / "2"), since)
    assert found.band == "medium" and found.title == "A new systemd file"


def test_the_files_looked_for_by_name_are_the_collector_s():
    collector = importlib.util.module_from_spec(SPEC)
    SPEC.loader.exec_module(collector)
    named = {*collector.CRON_FILES, *collector.STARTUP_FILES, *collector.HOOK_FILES}
    assert {*named, "/etc/systemd/system.conf", "/etc/systemd/user.conf"} == NAMED_FILES
    dirs = {*collector.STARTUP_DIRS}
    assert {f"/etc/{f.split('/')[2]}" for f, _ in collector.LINKED_FOLDERS} <= dirs
    assert {f.rsplit("/", 1)[0] for f, _ in collector.LINKED_HOOK_FOLDERS} <= {*collector.HOOK_DIRS}
    assert collector.OMARCHY_HOOKS in collector.HOME_STARTUP_DIRS


@pytest.mark.parametrize("second_name", [False, True])
def test_a_named_link_s_file_leaves_nothing_unsaid(tmp_path, second_name):
    """Its text isn't sent, and its hash or change time tells of an edit: the section is whole."""
    root = server(tmp_path)
    os.symlink("/opt/a", root / "etc/crontab")
    if second_name:
        os.link(root / "opt/a", root / "second")
    assert collected(root, tmp_path / "1").sections["cron"].complete
    assert not collected(root, tmp_path / "2", older=True).sections["cron"].complete


def test_a_named_file_new_since_an_older_baseline_though_old_by_its_dates(tmp_path):
    root = server(tmp_path)
    (root / "opt/d/pam_env.conf").write_text("a\n")
    before = collected(root, tmp_path / "1", older=True)
    since = datetime.now(UTC).isoformat()
    (root / "opt/d").rename(root / "etc/security")
    [found] = changes(before, collected(root, tmp_path / "2"), since)
    assert (found.title, found.band) == ("A new startup file", "medium")


def test_a_named_file_in_a_linked_folder_against_an_older_baseline(tmp_path):
    root = server(tmp_path)
    (root / "opt/d/pam_env.conf").write_text("a\n")
    os.symlink("../opt/d", root / "etc/security")
    before = collected(root, tmp_path / "1", older=True)
    since, now = datetime.now(UTC).isoformat(), collected(root, tmp_path / "2")
    assert "/etc/security/pam_env.conf" in now.sections["startup"].items
    assert changes(before, now, since) == []


@pytest.mark.parametrize(
    ("folder", "ending"),
    [("etc/fish/conf.d", "fish"), ("etc/fish/functions", "fish"),
     ("etc/fish/completions", "fish"), ("etc/lightdm/lightdm.conf.d", "conf"),
     ("etc/dnf/plugins/pre-transaction-actions.d", "action"),
     ("etc/dnf/plugins/post-transaction-actions.d", "action"),
     ("etc/dnf/libdnf5-plugins/actions.d", "actions"),
     ("home/jch/.config/omarchy/hooks/post-boot.d", "sh")],
)  # fmt: skip
def test_what_is_behind_a_linked_folder(tmp_path, folder, ending):
    root = server(tmp_path)
    section = "hooks" if "dnf" in folder else "startup"
    (root / folder).mkdir(parents=True)
    (root / folder / f"a.{ending}").write_text("a\n")
    real = collected(root, tmp_path / "real").sections[section].items
    assert "reached_from" not in real[f"/{folder}/a.{ending}"]
    (root / folder / f"a.{ending}").unlink()
    (root / folder).rmdir()
    os.symlink("/opt/none", root / folder)
    assert not collected(root, tmp_path / "none").sections[section].gaps
    (root / folder).unlink()
    os.symlink("/opt/d", root / folder)
    (root / f"opt/d/a.{ending}").write_text("a\n")
    ignored = "opt/d/a.sample" if "omarchy" in folder else "opt/d/notes"
    (root / ignored).write_text("a\n")
    older = collected(root, tmp_path / "0", older=True)
    since, before = datetime.now(UTC).isoformat(), collected(root, tmp_path / "1")
    assert before.sections[section].items[f"/opt/d/a.{ending}"]["reached_from"] == f"/{folder}"
    assert "/opt/d/notes" not in before.sections[section].items
    assert before.sections[section].complete
    assert changes(older, before, since) == changes(before, before) == []
    time.sleep(0.02)
    (root / f"opt/d/a.{ending}").write_text("b\n")
    (root / f"opt/d/b.{ending}").write_text("b\n")
    os.link(root / "opt/a", root / f"opt/d/c.{ending}")
    (root / ignored).write_text("b\n")
    now = collected(root, tmp_path / "2")
    for found in (changes(before, now), changes(older, now, since)):
        assert {f.band for f in found} == {"medium"}
        assert sorted(f.entities[0] for f in found) == [f"path:/opt/d/{n}.{ending}" for n in "abc"]


def test_a_file_under_run_doesnt_say_it_changed_when_its_date_isnt_known(tmp_path):
    """/run is made again at each boot, so its files' dates are left out. dracut writes such a
    file where the kernel is told to leave a driver out (2026-12-31)."""
    root = tmp_path / "root"
    for place in ("run/modprobe.d", "etc/modprobe.d"):
        (root / place).mkdir(parents=True)
        (root / place / "x.conf").write_text("blacklist nouveau\n")
    # Never hashed, as it has a second name: it keeps its change time, which a boot sets as well.
    (root / "run/modprobe.d/y.conf").write_text("blacklist nouveau\n")
    os.link(root / "run/modprobe.d/y.conf", root / "run/second")
    before = collected(root, tmp_path / "a", older=True)
    unread = set(NEW_UNIT_PLACES["system"])
    scope = before.live["systemd_scope"]
    scope["system"] = [p for p in scope["system"] if p not in unread]
    items = before.sections["systemd"].items
    for path in [p for p in items if "/modprobe.d" in p]:
        del items[path]
    after = collected(root, tmp_path / "b")

    def said(minutes):
        when = (datetime.now(UTC) + timedelta(minutes=minutes)).isoformat()
        return {f.summary: (f.band, f.uncertain) for f in changes(before, after, when)}

    # Judged all the same, whatever the baseline's time: it's no place to hide.
    unknown = (
        "the baseline's collector recorded nothing of it; whether it was there then isn't known"
    )
    known = "the baseline's collector recorded nothing of it; it changed after the baseline"
    run, second, etc = (f"/{p}" for p in ("run/modprobe.d/x.conf", "run/modprobe.d/y.conf",
                                          "etc/modprobe.d/x.conf"))  # fmt: skip
    assert said(1) == {run: ("medium", unknown)}
    assert said(-1) == {
        run: ("medium", unknown), second: ("medium", unknown), etc: ("medium", known),
    }  # fmt: skip


def test_only_a_date_outside_run_says_a_file_changed_after_the_baseline():
    from checker.checks.persistence import _when

    early, late = "2026-11-01T00:00:00+00:00", "2026-11-21T00:00:00+00:00"
    context = Context(host="h", bundle_id="b", events=[], snapshot=None)
    context.baseline_time = "2026-11-20T00:00:00+00:00"
    etc, run = "/etc/modprobe.d/x.conf", "/run/modprobe.d/x.conf"
    for path, item, changed in (
        (etc, {"ctime": late}, True),
        (etc, {"ctime": early, "target_ctime": late, "resolved": "/opt/x"}, True),
        (etc, {"ctime": early, "target_ctime": late, "resolved": "/run/x"}, False),
        (etc, {"ctime": None}, False),
        (etc, {"ctime": "x"}, False),
        (run, {"ctime": late}, False),
        # A link of its own that is new, and a file in a home that is a link to /run.
        (etc, {"type": "l", "ctime": late, "resolved": "/run/x"}, True),
        ("/home/svc/.bash_aliases", {"type": "-", "ctime": late, "resolved": "/run/svc/x"}, False),
        (run, {"target_ctime": late, "resolved": "/opt/x"}, False),
    ):
        said = _when(context, path, item)
        assert said == (
            "it changed after the baseline" if changed else "whether it was there then isn't known"
        ), (path, item)


def test_a_home_under_run_has_the_same_words_for_its_bin_folder():
    from checker.snapshot import Section, Snapshot

    path = "/run/svc/bin/make"
    item = {"type": "-", "mode": "0755", "sha256": "a" * 64, "home": "/run/svc", "home_bin": True}
    before, after = (
        Snapshot({"masking_version": 6, "full": True}, {"startup": Section(items)})
        for items in ({}, {path: item})
    )
    before.live["home_startup_scope"] = {"files": [".bashrc"], "dirs": []}
    after.live["home_startup_scope"] = {"files": [".bashrc"], "dirs": ["bin"]}
    after.live["system_commands"] = {"names": ["make"], "truncated": False}
    [found] = changes(before, after)
    assert found.variant == "home_bin_system" and found.band == "medium"
    assert found.uncertain == (
        "the baseline's collector didn't look for it; whether it was there then isn't known"
    )


def test_a_link_to_a_file_made_again_under_run_doesnt_say_it_changed(tmp_path):
    root = tmp_path / "root"
    (root / "etc/modprobe.d").mkdir(parents=True)
    (root / "run").mkdir()
    (root / "etc/modprobe.d/x.conf").symlink_to("/run/x.conf")
    before = collected(root, tmp_path / "a", older=True)
    unread = set(NEW_UNIT_PLACES["system"])
    scope = before.live["systemd_scope"]
    scope["system"] = [p for p in scope["system"] if p not in unread]
    items = before.sections["systemd"].items
    for path in [p for p in items if "/modprobe.d" in p]:
        del items[path]
    time.sleep(0.05)
    since = datetime.now(UTC).isoformat()
    time.sleep(0.05)
    (root / "run/x.conf").write_text("blacklist nouveau\n")  # after the baseline, as a boot would
    after = collected(root, tmp_path / "b")
    [found] = changes(before, after, since)
    assert (found.summary, found.band) == ("/etc/modprobe.d/x.conf", "medium")
    assert found.uncertain.endswith("; whether it was there then isn't known")


@pytest.mark.parametrize(
    ("leads_to", "by_then", "judged"),
    [
        ("../../systemd/user", False, False),  # systemd's own, made again by an update
        ("../../systemd/user", True, True),  # the baseline's collector read there: new is new
        ("/opt/d", False, True),
        ("/home/jch/x", False, True),  # there in the end, by way of another's link
        ("../../systemd/system", False, True),  # its files would run for users as well
    ],
)
def test_systemd_s_own_link_to_a_folder_read_all_along(tmp_path, leads_to, by_then, judged):
    """With no result of package checking, an update of systemd left it as a new file."""
    root = server(tmp_path)
    (root / "etc/xdg/systemd").mkdir(parents=True)
    (root / "etc/systemd/user").mkdir(parents=True)
    (root / "etc/systemd/system").mkdir()
    (root / "home/jch").mkdir(parents=True)
    os.symlink("/etc/systemd/user", root / "home/jch/x")
    before = collected(root, tmp_path / "1", older=not by_then)
    if not by_then:
        del before.live["systemd_scope"]
    since = datetime.now(UTC).isoformat()
    time.sleep(0.02)
    os.symlink(leads_to, root / "etc/xdg/systemd/user")
    now = collected(root, tmp_path / "2")
    assert "/etc/xdg/systemd/user" in now.sections["systemd"].items
    found, context = findings(before, now, since)
    assert [(f.band, f.entities) for f in found] == (
        [("medium", ["path:/etc/xdg/systemd/user"])] if judged else []
    )
    assert not any("didn't look for" in g for g in context.gaps)
    # A unit put behind it is judged, whatever is said of the link.
    (root / "etc/systemd/user/evil.service").write_text("[Service]\nExecStart=/x\n")
    units = [f.entities for f in changes(before, collected(root, tmp_path / "3"), since)]
    assert ["path:/etc/systemd/user/evil.service"] in units


def test_systemd_s_own_link_is_judged_when_the_folder_leads_elsewhere(tmp_path):
    root = server(tmp_path)
    (root / "etc/xdg/systemd").mkdir(parents=True)
    (root / "etc/systemd").mkdir()
    os.symlink("/opt/d", root / "etc/systemd/user")
    before = collected(root, tmp_path / "1", older=True)
    del before.live["systemd_scope"]
    since = datetime.now(UTC).isoformat()
    time.sleep(0.02)
    os.symlink("../../systemd/user", root / "etc/xdg/systemd/user")
    [found] = changes(before, collected(root, tmp_path / "2"), since)
    assert found.band == "medium" and found.entities == ["path:/etc/xdg/systemd/user"]


@pytest.mark.parametrize(
    ("leads_to", "edited", "judged"),
    [
        ("../modules", False, False),  # Ubuntu's own, made again by an update of systemd
        ("../modules", True, True),
        ("/opt/a", False, True),  # as old, but not where systemd's leads
        ("/opt/m", False, True),  # there in the end, by way of another link
    ],
)
def test_ubuntu_s_link_to_the_modules_file_is_as_old_as_that_file(
    tmp_path, leads_to, edited, judged
):
    root = server(tmp_path)
    (root / "etc/modules-load.d").mkdir()
    (root / "etc/modules").write_text("a\n")
    os.symlink("/etc/modules", root / "opt/m")
    before = collected(root, tmp_path / "1", older=True)
    del before.live["systemd_scope"]
    since = datetime.now(UTC).isoformat()
    time.sleep(0.02)
    link = "/etc/modules-load.d/modules.conf"
    os.symlink(leads_to, root / link[1:])
    if edited:
        (root / "etc/modules").write_text("evil\n")
    found, context = findings(before, collected(root, tmp_path / "2"), since)
    assert [(f.band, f.entities) for f in found] == (
        [("medium", [f"path:{link}"])] if judged else []
    )
    # Not judged, it's named, to look at before a new baseline accepts it.
    assert any("look through them first" in g and link in g for g in context.gaps) != judged
