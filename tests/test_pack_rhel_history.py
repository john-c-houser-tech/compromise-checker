"""Dating a fix on Rocky Linux, AlmaLinux and RHEL (#553): across an upgrade from 9 to 10, and for
a package removed since. Versions are of the shapes an AlmaLinux server upgraded on 2026-12-31 has
in dnf's history; the fixes and the times are made up."""

import time
from datetime import UTC, datetime

import pytest
from test_pack_release_upgrade import entry, on, pack

from checker.checks.packs import _was_exposed
from checker.packs.exposure import CANT_JUDGE, FIXED, NOT_AFFECTED, VULNERABLE, _named, judge

NINE = {"os": {"id": "almalinux", "version_id": "9.9"}}
TEN = {"os": {"id": "almalinux", "version_id": "10.2"}}
NOW = datetime(2026, 10, 30, tzinfo=UTC)  # ten days into the window, from 2026-10-20
OLD, FIX, LAST = "1.0.9-7.el9_5", "1.0.9-9.el9_7", "1.0.9-10.el9_8.1"
NEW, NEW_OLD = "1.1.0-7.el10_2", "1.1.0-6.el10"
BROTLI = pack(entry("rhel:9", "brotli", FIX), entry("rhel:10", "brotli", NEW))


def change(action, version, when, previous=None, name="brotli", arch="x86_64"):
    """As the collector sends one of dnf's. Before 0.3.14, `previous` was only a removal's."""
    fields = {"manager": "rpm", "name": name, "arch": arch}
    fields |= {"version": version} if version else {}
    fields |= {"previous": previous} if previous else {}
    return {"time": when, "type": f"package.{action}", "fields": fields}


def gone(version, when, **more):
    return change("remove", None, when, version, **more)


UPGRADED = 28  # the day, in October


def judged(history, version=None, host=TEN, pack=BROTLI, earlier=(), whole=True, listed=None):
    """`listed`: what else is installed. A server on 10 was upgraded on the 28th."""
    listing = {"brotli x86_64": version} if version else {}
    listing |= listed or {}
    if host is TEN:
        listing = {"almalinux-release x86_64": "10.3-15.el10"} | listing
    when = datetime.fromisoformat(on(UPGRADED, 1)).timestamp()
    items = {k: {"manager": "rpm", "version": v, "installed": when} for k, v in listing.items()}
    return judge(pack, host, items, [], NOW, True, history, list(earlier), whole)


# --- An upgrade from 9 to 10, which dnf's history says nothing of --------------------------------


def test_a_fix_before_the_upgrade_keeps_its_date():
    history = [
        change("install", OLD, on(1)),
        change("upgrade", FIX, on(22)),
        change("upgrade", LAST, on(25)),
    ]
    found = judged(history, NEW)
    assert found.status == FIXED and found.fix_time_exact
    assert found.exposed_until == on(22) and found.share == pytest.approx(0.2)
    # Part of the history is missing: the upgrade may not be the only change it lacks.
    assert judged(history, NEW, whole=False).exposed_until == on(28, 1)


def test_never_fixed_until_the_upgrade_is_exposed_until_it():
    found = judged([change("install", OLD, on(1))], NEW)
    assert found.status == FIXED and found.exposed_until == on(28, 1)


def test_an_update_after_the_upgrade_may_be_the_fix():
    """The version the upgrade brought isn't known, unless the history names it."""
    history = [change("upgrade", FIX, on(22)), change("upgrade", NEW, on(29))]
    assert judged(history, NEW).exposed_until == on(29)
    for brought, until in ((NEW, on(22)), (NEW_OLD, on(29))):
        history[1] = change("upgrade", "1.1.0-8.el10_3", on(29), brought)
        assert judged(history, "1.1.0-8.el10_3").exposed_until == until


@pytest.mark.parametrize("line", [[], [gone(FIX, on(27))]])
def test_taken_away_for_the_upgrade_or_by_it_and_put_back(line):
    history = [
        change("install", OLD, on(1)),
        change("upgrade", FIX, on(22)),
        *line,
        change("install", NEW, on(29)),
    ]
    assert judged(history, NEW).exposed_until == on(22)
    assert judged(history, NEW, whole=False).exposed_until == on(29)


def test_a_vulnerable_package_the_upgrade_took_away_was_exposed_until_then():
    found = judged([change("install", OLD, on(1))])
    assert found.status == FIXED and found.exposed_until == on(28, 1)
    assert (found.fix_time_exact, found.fix_source) == (False, "unseen")
    assert judged([change("install", FIX, on(1))]).status == NOT_AFFECTED


def test_one_gone_without_a_line_or_an_upgrade_counts_until_now_at_the_latest():
    found = judged([change("install", OLD, on(1))], host=NINE)
    assert (found.status, found.exposed_until) == (FIXED, NOW.isoformat())
    assert (found.fix_time_exact, found.fix_source) == (False, "unseen")
    # A version that names no release, on a server that was upgraded.
    assert judged([change("install", "1.0-1", on(1))]).exposed_until == NOW.isoformat()


def test_when_it_was_upgraded_is_as_late_as_the_listing_and_the_history_allow():
    history = [change("install", OLD, on(1))]
    both = {"almalinux-release x86_64": "10.3-15.el10"}
    assert judge(BROTLI, TEN, {}, [], NOW, True, history, [], True).share == 1.0  # not listed
    both |= {"bash x86_64": "5.2-1.el10", "rocky-release noarch": "10.3-1.el10"}
    for installed, until in ((on(24), on(24)), ("2030-01-01T00:00:00+00:00", on(26))):
        when = datetime.fromisoformat(installed).timestamp()
        items = {k: {"manager": "rpm", "version": v, "installed": when} for k, v in both.items()}
        items["bash x86_64"]["installed"] = datetime(2026, 10, 26, tzinfo=UTC).timestamp()
        items["rocky-release noarch"]["installed"] = 0
        found = judge(BROTLI, TEN, items, [], NOW, True, history, [], True)
        assert found.exposed_until == until
        items["bash x86_64"]["version"] = "5.1-9.el9"  # left from 9
        found = judge(BROTLI, TEN, items, [], NOW, True, history, [], True)
        assert found.exposed_until == (until if until == on(24) else NOW.isoformat())
        items["bash x86_64"] |= {"version": "5.2-1.el10", "manager": "dpkg"}
        found = judge(BROTLI, TEN, items, [], NOW, True, history, [], True)
        assert found.exposed_until == (until if until == on(24) else NOW.isoformat())
    late = [change("upgrade", OLD, on(29))]  # after the upgrade: when it went isn't known
    assert judged(late).exposed_until == NOW.isoformat()


def test_one_still_installed_is_dated_by_its_own_install():
    """The package that names the release is updated later too."""
    items = {
        "brotli x86_64": {"manager": "rpm", "version": NEW, "installed": on(27)},
        "almalinux-release x86_64": {"manager": "rpm", "version": "10.3", "installed": on(29)},
    }
    found = judge(BROTLI, TEN, items, [], NOW, True, [change("install", OLD, on(1))], [], True)
    assert found.exposed_until == on(27)


def test_removed_before_the_upgrade_is_dated_by_its_removal():
    found = judged([change("install", OLD, on(1)), gone(OLD, on(27))])
    assert (found.removed_at, found.fix_time_exact) == (on(27), True)


def test_removed_before_the_upgrade_and_there_again_without_a_line():
    history = [
        change("upgrade", FIX, on(22)),
        gone(FIX, on(27)),
        change("upgrade", NEW, on(29)),
    ]
    assert judged(history, NEW).exposed_until == on(29)


def test_an_rpm_put_on_ubuntu_says_nothing_of_an_upgrade():
    ubuntu = {"os": {"id": "ubuntu", "version_id": "24.04"}}
    alien = pack(entry("ubuntu:24.04", "brotli", "2-1", "*"))
    history = [change("install", "1-1.el9", on(1))]
    assert judge(alien, ubuntu, {}, [], NOW, True, history, [], True).status == NOT_AFFECTED


def test_one_the_upgrade_replaced_and_dnf_removed_later():
    history = [change("install", OLD, on(1)), gone(NEW, on(29))]
    found = judged(history)
    assert (found.exposed_until, found.fix_source) == (on(28, 1), "unseen")
    history[1] = gone(NEW_OLD, on(29))
    assert judged(history).removed_at == on(29)
    # Put back or updated before the release package's own last update.
    history[1:] = [change("install", NEW, on(26)), gone(NEW, on(27))]
    assert judged(history).exposed_until == on(26)
    history[1:] = [change("upgrade", NEW, on(26)), gone(NEW, on(27))]
    assert judged(history).exposed_until == on(26)


def test_what_the_upgrade_took_away_has_no_part_in_a_later_install():
    """Neither by the history nor by a collection from before the upgrade."""
    two = pack(
        entry("rhel:9", "brotli", FIX), entry("rhel:9", "libs", "2-2.el9"),
        entry("rhel:10", "brotli", NEW), entry("rhel:10", "libs", "3-2.el10"),
    )  # fmt: skip
    listing = {"libs x86_64": {"manager": "rpm", "version": "2-1.el9"}}
    earlier = [(datetime(2026, 10, 24, tzinfo=UTC), listing, "rhel:9")]
    history = [change("install", "2-1.el9", on(1), name="libs"), change("install", NEW, on(29))]
    assert judged(history, NEW, pack=two).exposed_until == on(28, 1)
    assert judged(history[1:], NEW, pack=two, earlier=earlier).exposed_until == on(28, 1)
    history[1] = change("install", NEW, on(27))
    assert judged(history[1:], NEW, pack=two, earlier=earlier).exposed_until == on(27)


def test_a_build_an_upgrade_left_is_there_until_its_own_removal():
    history = [change("install", OLD, on(1)), gone(OLD, on(29))]
    assert judged(history).removed_at == on(29)


def test_a_vulnerable_build_of_ten_starts_it_again():
    history = [
        change("upgrade", FIX, on(21)),
        change("upgrade", NEW_OLD, on(24)),
        change("upgrade", NEW, on(28)),
    ]
    assert judged(history, NEW).exposed_until == on(28)


def test_what_is_installed_now_is_judged_by_the_release_now():
    history = [change("install", FIX, on(1))]
    found = judged(history, FIX)
    assert found.status == VULNERABLE and found.share == 1.0


def test_a_build_that_names_no_release_is_judged_by_the_release_now():
    history = [change("upgrade", "1.1.0-99", on(22)), change("upgrade", NEW, on(28))]
    strict = pack(entry("rhel:9", "brotli", "1.1.0-1", "*"), entry("rhel:10", "brotli", NEW))
    assert judged(history, NEW, pack=strict).exposed_until == on(28)


def test_one_that_names_no_release_was_exposed_until_it_was_removed():
    assert judged([gone("1.0-1", on(28))]).removed_at == on(28)


def test_a_pack_with_entries_for_ten_alone_judges_by_them():
    history = [change("upgrade", LAST, on(22)), change("upgrade", NEW, on(28))]
    ten = pack(entry("rhel:10", "brotli", NEW))
    assert judged(history, NEW, pack=ten).exposed_until == on(28)


def test_an_entry_for_ubuntu_has_no_say():
    both = pack(entry("ubuntu:24.04", "brotli", "1.0-1"), entry("rhel:10", "brotli", NEW))
    history = [change("upgrade", LAST, on(22)), change("upgrade", NEW, on(28))]
    assert judged(history, NEW, pack=both).exposed_until == on(28)


def test_an_entry_for_the_rhel_family_has_no_say_on_ubuntu():
    both = pack(entry("rhel:9", "brotli", "2-2.el9"), entry("ubuntu:24.04", "php8.4-fpm", "8-1"))
    ubuntu = {"os": {"id": "ubuntu", "version_id": "24.04"}}
    listing = {"brotli amd64": {"manager": "dpkg", "version": "2-1", "installed": 0}}
    assert judge(both, ubuntu, listing, [], NOW).status == NOT_AFFECTED


def test_an_earlier_collection_is_judged_by_the_release_it_was_made_on():
    listing = {"brotli i686": {"manager": "rpm", "version": FIX}}
    earlier = [(datetime(2026, 10, 24, tzinfo=UTC), listing, "rhel:9")]
    history = [gone(FIX, on(26)), change("install", NEW, on(28))]
    assert judged(history, NEW, earlier=earlier).exposed_until == on(26)
    unknown = [(*earlier[0][:2], None)]
    assert judged(history, NEW, earlier=unknown).exposed_until == on(28)


@pytest.mark.parametrize(
    ("version", "releases"),
    [
        ("8.0.30-8.el9_9.3.alma.2", {"rhel:9"}),
        ("1:3.5.10-1.el10", {"rhel:10"}),
        ("1.24-3.module_el9.4.0+100+ab12cd34", {"rhel:9"}),
        ("1.24-3.module+el8.4.0+100+ab12cd34", {"rhel:8"}),
        ("8.3.30-1.el9.remi", {"rhel:9"}),
        ("2026.2.92_v9.0.319-90.3.el9_8", {"rhel:9"}),
        ("1.0-1.fc42", set()),
        ("1.0-1.el1234", set()),
        ("1.0-1.model9", set()),
    ],
)
def test_the_release_a_build_names(version, releases):
    assert _named(version, "rpm") == releases


# --- What an upgrade leaves behind ---------------------------------------------------------------


LIBS = pack(entry("rhel:9", "old-libs", "2-2.el9"), entry("rhel:10", "brotli", NEW))


@pytest.mark.parametrize(
    ("version", "status"),
    [("2-1.el9", CANT_JUDGE), ("2-2.el9", NOT_AFFECTED), ("2-1", NOT_AFFECTED),
     ("2-1.el10", NOT_AFFECTED), ("2-1.el11", NOT_AFFECTED)],
)  # fmt: skip
def test_a_vulnerable_package_of_nine_left_on_ten_cant_be_judged(version, status):
    found = judged([], pack=LIBS, listed={"old-libs x86_64": version})
    assert found.status == status
    if status == CANT_JUDGE:
        assert found.packages[0].why == (
            "a build for release 9, where the pack calls it vulnerable; the pack says nothing of it"
            " on release 10")  # fmt: skip


def test_one_left_behind_exposed_the_server_until_it_was_removed():
    found = judged([gone("2-1.el9", on(28), name="old-libs")], pack=LIBS)
    assert found.status == FIXED and found.exposed_until == found.removed_at == on(28)


def test_a_build_of_ten_on_nine_isnt_one_left_behind():
    found = judged([], host=NINE, pack=pack(entry("rhel:9", "brotli", FIX),
                                            entry("rhel:10", "new-libs", "2-2.el10")),
                   listed={"new-libs x86_64": "2-1.el10"})  # fmt: skip
    assert found.status == NOT_AFFECTED


def test_fixed_before_the_history_and_taken_away_was_exposed_until_it_starts_at_the_latest():
    history = [change("install", "1-1.el9", on(23), name="other"), gone(FIX, on(26))]
    found = judged(history)
    assert (found.exposed_until, found.fix_time_exact, found.fix_source) == (
        on(23), False, "history")  # fmt: skip
    assert judged(history, host=NINE).status == NOT_AFFECTED  # never upgraded: as before


# --- Removed since -------------------------------------------------------------------------------


@pytest.mark.parametrize("host", [NINE, TEN])
def test_fixed_and_then_removed_was_exposed_until_the_fix(host):
    history = [
        change("install", OLD, on(1)),
        change("upgrade", FIX, on(25)),
        gone(FIX, on(26)),
    ]
    found = judged(history, host=host)
    assert found.status == FIXED and found.removed_at is None and found.fix_time_exact
    assert found.exposed_until == on(25) and found.share == pytest.approx(0.5)


def test_an_update_from_one_vulnerable_version_to_another_ends_nothing():
    history = [
        change("install", OLD, on(1)),
        change("upgrade", "1.0.9-8.el9_6", on(22)),
        change("upgrade", FIX, on(25)),
        gone(FIX, on(26)),
    ]
    assert judged(history, host=NINE).exposed_until == on(25)


def test_fixed_all_along_and_removed_exposed_nothing():
    history = [
        change("install", FIX, on(21)),
        change("upgrade", LAST, on(25)),
        gone(LAST, on(26)),
    ]
    assert judged(history, host=NINE).status == NOT_AFFECTED


def test_an_update_whose_version_before_isnt_known_is_taken_for_the_fix():
    history = [change("upgrade", LAST, on(25)), gone(LAST, on(26))]
    found = judged(history, host=NINE)
    assert found.status == FIXED and found.exposed_until == on(25) and not found.fix_time_exact
    # A first install had nothing before it, and a change back had a later version.
    for action in ("install", "reinstall", "downgrade"):
        history[0] = change(action, LAST, on(25))
        assert judged(history, host=NINE).status == NOT_AFFECTED


def test_one_still_installed_is_dated_by_its_own_history():
    for previous in (OLD, None):  # the first as 0.3.14 collects it, the second as before
        history = [change("upgrade", FIX, on(22), previous), change("upgrade", LAST, on(25))]
        found = judged(history, LAST, host=NINE)
        assert found.exposed_until == on(22) and found.fix_time_exact is bool(previous)


def test_each_architecture_is_a_package_of_its_own():
    history = [
        change("install", OLD, on(1), arch="i686"),
        change("install", FIX, on(1)),
        change("upgrade", LAST, on(23)),
        change("upgrade", LAST, on(25), arch="i686"),
        gone(LAST, on(26), arch="i686"),
    ]
    assert judged(history, LAST, host=NINE).exposed_until == on(25)


def test_the_version_dnf_says_it_replaced_counts_before_the_one_last_known():
    history = [
        change("install", FIX, on(1)),
        change("upgrade", LAST, on(25), OLD),
        gone(LAST, on(26)),
    ]
    found = judged(history, host=NINE)
    assert found.exposed_until == on(25) and found.fix_time_exact
    history = [change("upgrade", LAST, on(25), FIX), gone(LAST, on(26))]
    assert judged(history, host=NINE).status == NOT_AFFECTED


def test_one_for_every_architecture_takes_the_place_of_each():
    history = [
        change("install", FIX, on(1)),
        change("install", OLD, on(1), arch="i686"),
        change("upgrade", LAST, on(24), arch="noarch"),
        gone(LAST, on(26), arch="noarch"),
    ]
    found = judged(history, host=NINE)
    assert found.exposed_until == on(24) and found.fix_time_exact
    history[:3] = [change("install", OLD, on(1), arch="noarch"), change("upgrade", LAST, on(24))]
    history[-1] = gone(LAST, on(26))
    found = judged(history, host=NINE)
    assert found.exposed_until == on(24) and found.fix_time_exact


def test_a_version_removed_isnt_the_one_a_later_update_replaced():
    history = [
        change("install", OLD, on(1)),
        gone(OLD, on(21)),
        change("install", FIX, on(23), arch="noarch"),
        change("upgrade", LAST, on(25), arch="noarch"),
        gone(LAST, on(26), arch="noarch"),
    ]
    assert judged(history, host=NINE).exposed_until == on(21)


def test_one_whose_architecture_changed_wasnt_fixed_before_the_history():
    history = [
        change("install", FIX, on(21)),
        change("upgrade", LAST, on(24), arch="noarch"),
        gone(LAST, on(26), arch="noarch"),
    ]
    assert judged(history).status == NOT_AFFECTED


def test_updates_of_what_the_pack_doesnt_name_expose_nothing():
    history = [change("upgrade", "5.1.8-10.el9", on(25), name="bash")]
    assert judged(history, host=NINE).status == NOT_AFFECTED


def test_removed_and_installed_again_in_between():
    history = [
        change("install", OLD, on(1)),
        gone(OLD, on(21)),
        change("install", FIX, on(23)),
        change("upgrade", LAST, on(25)),
        gone(LAST, on(26)),
    ]
    assert judged(history, host=NINE).exposed_until == on(21)


def test_the_report_says_it_ended_and_the_history_doesnt_say_when():
    found = judged([change("install", OLD, on(1))])
    said = _was_exposed(found, "a pack", "pack:x", None).summary
    assert (
        "until it was replaced or removed, by 2026-10-28T01:00 at the latest (the package history"
        " doesn't say when): at most 8.0 days"
    ) in said
    found.window_end, found.exposed_until = on(25), on(25)
    said = _was_exposed(found, "a pack", "pack:x", None).summary
    assert (
        "until the window closed at 2026-10-25T00:00 at the latest (it was replaced or removed, and"
        " the package history doesn't say when): at most 5"
    ) in said


# --- What the history shows only in part ----------------------------------------------------------

NEWER = "1.1.0-8.el10_3"


def release_package(when, before, after):
    return change("upgrade", after, when, before, name="almalinux-release")


def test_when_the_upgrade_was_is_by_its_first_sign():
    """Not only by the release package's last install, which a point release moves."""
    history = [change("install", OLD, on(1))]
    for line in (
        release_package(on(22), "10.1-1.el10", "10.2-1.el10"),
        release_package(on(22), None, "10.2-1.el10"),
        release_package(on(22), "10.1-1.el10", "10.2-1"),
    ):
        assert judged([*history, line]).exposed_until == on(22)
    nine = release_package(on(22), "9.8-1.el9", "9.9-1.el9")
    assert judged([*history, nine]).exposed_until == on(28, 1)
    bash = change("upgrade", "5.2-2.el10", on(22), "5.2-1.el10", name="bash")
    assert judged([*history, bash]).exposed_until == on(22)
    other = change("upgrade", NEW, on(22), name="vendors")  # can have been put on 9
    assert judged([*history, other]).exposed_until == on(28, 1)
    earlier = [(datetime(2026, 10, 24, tzinfo=UTC), {}, "rhel:10")]
    assert judged(history, earlier=earlier).exposed_until == on(24)
    there = {"brotli x86_64": {"manager": "rpm", "version": OLD}}
    assert judged(history, earlier=[(earlier[0][0], there, "rhel:9")]).exposed_until == on(28, 1)


def test_the_package_that_names_the_release_is_an_rpm():
    items = {
        "redhat-release x86_64": {"manager": "rpm", "version": "10.3", "installed": on(24)},
        "redhat-release amd64": {"manager": "dpkg", "version": "10.3", "installed": on(27)},
    }
    found = judge(BROTLI, TEN, items, [], NOW, True, [change("install", OLD, on(1))], [], True)
    assert found.exposed_until == on(24)


def test_a_version_installed_well_after_the_upgrade_wasnt_brought_by_it():
    history = [change("upgrade", FIX, on(15), OLD)]
    earlier = [(datetime(2026, 10, 24, tzinfo=UTC), {}, "rhel:10")]
    found = judged(history, NEW, earlier=earlier)  # installed on the 28th
    assert (found.exposed_until, found.fix_time_exact) == (on(28, 1), False)
    assert judged(history, NEW).share == 0


def test_an_update_after_the_upgrade_that_names_a_fixed_version():
    history = [change("install", OLD, on(1)), change("upgrade", NEWER, on(29), NEW)]
    found = judged(history, NEWER)
    assert (found.exposed_until, found.fix_time_exact, found.fix_source) == (
        on(28, 1), False, "unseen")  # fmt: skip
    history[1] = change("upgrade", NEWER, on(27), NEW)  # the release package came later
    assert judged(history, NEWER).exposed_until == on(27)


def test_a_reinstall_names_a_version_that_was_there():
    history = [change("upgrade", FIX, on(22), OLD), change("reinstall", NEW, on(29))]
    assert judged(history, NEW).exposed_until == on(22)
    vulnerable = [change("install", OLD, on(1)), change("reinstall", OLD, on(25))]
    assert judged(vulnerable, host=NINE).exposed_until == NOW.isoformat()
    vulnerable[1] = change("reinstall", FIX, on(25))  # another version came without a line
    found = judged([*vulnerable, gone(FIX, on(26))], host=NINE)
    assert (found.exposed_until, found.fix_source) == (on(25), "unseen")


def test_one_first_named_after_the_upgrade_was_something_else_before_it():
    nine = change("upgrade", "5.1-2.el9", on(1), name="bash")
    for lines in (
        [gone(NEW, on(29))],
        [change("upgrade", NEWER, on(29), NEW), gone(NEWER, on(29))],
    ):
        found = judged([nine, *lines])
        assert (found.exposed_until, found.fix_time_exact, found.fix_source) == (
            on(28, 1), False, "unseen")  # fmt: skip
        assert judged(lines).status == NOT_AFFECTED  # nothing says that it was upgraded
        late = nine | {"time": on(29)}  # another release's package, put on it since
        assert judged([*lines, late]).status == NOT_AFFECTED
        earlier = [(datetime(2026, 10, 24, tzinfo=UTC), {}, "rhel:9")]
        # What was there between the upgrade and the history's start isn't known.
        assert judged(lines, earlier=earlier).exposed_until == on(29)
    assert judged([nine, gone(NEW, on(27))]).exposed_until == on(27)


def test_a_version_the_history_last_named_isnt_the_one_replaced():
    history = [change("install", OLD, on(1)), change("upgrade", LAST, on(25), FIX),
               gone(LAST, on(26))]  # fmt: skip
    found = judged(history, host=NINE)
    assert (found.exposed_until, found.fix_time_exact, found.fix_source) == (
        on(25), False, "unseen")  # fmt: skip
    assert judged([history[0], gone(FIX, on(25))], host=NINE).exposed_until == on(25)
    assert judged([history[0], change("install", FIX, on(25)), gone(FIX, on(26))],
                  host=NINE).exposed_until == on(25)  # fmt: skip


def test_one_of_two_architectures_isnt_known_after_the_upgrade():
    history = [
        change("install", FIX, on(1), arch="i686"),
        change("install", NEW, on(28, 2)),
        change("upgrade", NEWER, on(29), arch="noarch"),
        gone(NEWER, on(29, 1), arch="noarch"),
    ]
    assert judged(history).exposed_until == on(29)


def test_one_that_cant_be_judged_and_went_without_a_line_counts():
    strict = pack(entry("rhel:9", "brotli", FIX, "1.0.9*"), entry("rhel:10", "brotli", NEW))
    assert judged([change("install", "1.1.9-1.el9", on(1))], pack=strict).exposed_until == on(28, 1)


@pytest.mark.parametrize("arch", ["noarch", None])
def test_one_still_listed_didnt_go(arch):
    listed = {"brotli noarch": NEW}
    history = [change("install", OLD, on(1), arch=arch)]
    items = {"almalinux-release x86_64": on(29), "brotli noarch": on(27)}
    items = {k: {"manager": "rpm", "version": listed.get(k, "10.3"), "installed": v}
             for k, v in items.items()}  # fmt: skip
    found = judge(BROTLI, TEN, items, [], NOW, True, history, [], True)
    assert found.exposed_until == on(27)


def test_a_line_without_an_architecture_is_of_any():
    history = [change("install", OLD, on(1)), change("upgrade", FIX, on(25), arch=None),
               gone(FIX, on(26), arch=None)]  # fmt: skip
    found = judged(history, host=NINE)
    assert found.exposed_until == on(25) and found.fix_time_exact


def test_a_version_that_names_two_releases_isnt_taken_for_either():
    """`crossed` needs every release it names to be before the other's."""
    found = judged([change("install", "1.0.9-7.el9.el10", on(1))])
    assert found.exposed_until == NOW.isoformat()


@pytest.mark.parametrize(
    ("os", "manager"),
    [({"id": "ubuntu", "version_id": "24.04"}, "dpkg"), ({"id": "arch"}, "pacman")],
)
def test_only_dnfs_history_is_read_for_what_it_leaves_out(os, manager):
    """The others log every change."""
    some = pack(entry("ubuntu:24.04", "brotli", "2-1", "*"), entry("arch", "brotli", "2-1"))
    for history in (
        [change("install", "1-1", on(1))],
        [change("install", "1-1", on(1)), change("reinstall", "1-1", on(25))],
        [change("upgrade", "2-1", on(25))],
    ):
        assert judge(some, {"os": os}, {}, [], NOW, True, history, [], True).status == NOT_AFFECTED


def test_a_history_made_to_be_slow_isnt():
    many = [change("install", OLD, on(1), name=name, arch=f"a{n}")
            for name in ("brotli", "other") for n in range(20000)]  # fmt: skip
    began = time.process_time()
    judged(many, host=NINE)
    assert time.process_time() - began < 5


def test_an_ubuntu_servers_rpm_versions_say_nothing_of_an_upgrade():
    """Converted packages: a change the log doesn't have is missing, whatever they're named."""
    ubuntu = {"os": {"id": "ubuntu", "version_id": "24.04"}}
    alien = pack(entry("ubuntu:24.04", "brotli", "2-1", "*"))
    listing = {"brotli amd64": {"manager": "dpkg", "version": "3-1.el10", "installed": on(28)}}
    history = [change("upgrade", "2-2.el9", on(22), "1-1", arch="amd64")]
    found = judge(alien, ubuntu, listing, [], NOW, True, history, [], True)
    assert found.exposed_until == on(28)


def test_another_releases_package_installed_after_the_upgrade_is_still_there():
    two = pack(
        entry("rhel:9", "brotli", FIX), entry("rhel:9", "libs", "2-2.el9"),
        entry("rhel:10", "brotli", NEW), entry("rhel:10", "libs", "3-2.el10"),
    )  # fmt: skip
    history = [
        change("install", "2-1.el9", on(28, 5), name="libs"),
        change("install", NEW, on(29)),
        gone("2-1.el9", on(29, 5), name="libs"),
    ]
    assert judged(history, NEW, pack=two).packages[0].fresh is False
    assert judged(history[1:], NEW, pack=two).packages[0].fresh is True


def test_a_vulnerable_version_installed_again_has_no_end():
    history = [change("install", OLD, on(1)), change("reinstall", OLD, on(25))]
    found = judged(history, OLD, host=NINE)
    assert (found.status, found.fixed_at, found.fix_time_exact) == (VULNERABLE, None, False)


def test_a_fix_keeps_its_date_when_the_package_is_no_longer_for_all_architectures():
    history = [change("upgrade", FIX, on(22), OLD, arch="noarch"),
               change("upgrade", LAST, on(25), FIX)]  # fmt: skip
    assert judged(history, LAST, host=NINE).exposed_until == on(22)


def test_an_update_after_the_upgrade_from_a_version_the_pack_says_nothing_of():
    some = pack(entry("rhel:9", "brotli", FIX), entry("rhel:10", "brotli", NEW, "1.1*"),
                other_builds="not_affected")  # fmt: skip
    history = [change("install", OLD, on(1)), change("upgrade", NEW, on(29), "1.0.9-1.el10")]
    assert judged(history, NEW, pack=some).exposed_until == on(29)


APRIL = "2026-04-10T00:00:00+00:00"


def test_a_point_release_in_the_window_isnt_the_upgrade_to_it():
    """Upgraded in April, as its core packages show; almalinux-release is of October."""
    release = release_package(on(26), "10.1-1.el10", "10.2-1.el10")
    january = change("install", OLD, "2026-01-05T00:00:00+00:00")
    bash = change("upgrade", "5.2-2.el10", APRIL, "5.2-1.el10", name="bash")
    assert judged([january, bash, release]).status == NOT_AFFECTED
    assert judged([january, release]).exposed_until == on(26)
    items = {
        "almalinux-release x86_64": {"manager": "rpm", "version": "10.2", "installed": on(26)},
        "filesystem x86_64": {"manager": "rpm", "version": "3.18-16.el10", "installed": APRIL},
    }
    found = judge(BROTLI, TEN, items, [], NOW, True, [january, release], [], True)
    assert found.status == NOT_AFFECTED


def test_a_vendors_package_for_an_earlier_release_isnt_an_upgrade():
    nine = release_package(on(25), "9.8-1.el9", "9.9-1.el9")
    vendors = change("install", "3.5-1.el8", on(5), name="percona-toolkit")
    assert judged([vendors, nine, gone(FIX, on(27))], host=NINE).status == NOT_AFFECTED


def test_removing_an_older_one_doesnt_end_a_later_one():
    later = "1.0.9-8.el9_6"
    for lines in (
        # Another architecture's, and an older one that an interrupted update had left.
        [change("upgrade", later, on(21), OLD, arch="noarch"), gone(OLD, on(21), arch="i686")],
        [change("upgrade", later, on(21), OLD), gone(OLD, on(22))],
    ):
        found = judged([change("install", OLD, on(1)), *lines])
        assert (found.exposed_until, found.fix_time_exact) == (on(28, 1), False)
    # A fixed one removed for one architecture says nothing of what there is for all.
    lines = [change("install", OLD, on(1), arch="noarch"), gone(FIX, on(22), arch="i686")]
    assert judged(lines).exposed_until == on(28, 1)


def test_kernels_are_installed_side_by_side():
    some = pack(entry("rhel:9", "kernel-core", "5.14-570.el9"),
                entry("rhel:10", "kernel-core", "6.12-100.el10"))  # fmt: skip
    first, second, fixed, newer = (f"5.14-{n}.el9" for n in (503, 550, 570, 580))

    def kernel(version, when):
        return change("install", version, when, name="kernel-core")

    def away(version, when):
        return gone(version, when, name="kernel-core")

    def until(history, listed=(), host=TEN):
        items = {f"kernel-core x86_64 {v}": {"manager": "rpm", "version": v, "installed": on(21)}
                 for v in listed}  # fmt: skip
        items["almalinux-release x86_64"] = {
            "manager": "rpm", "version": "10.3", "installed": on(28)}  # fmt: skip
        return judge(some, host, items, [], NOW, True, history, [], True).exposed_until

    start = [kernel(first, on(1)), kernel(fixed, on(21))]
    assert until(start) == on(28)  # the fixed one didn't replace the first
    assert until(start, [fixed], NINE) == NOW.isoformat()
    assert until([*start, kernel(newer, on(25)), away(first, on(25))], [fixed, newer], NINE) == (
        on(25))  # fmt: skip
    two = [kernel(first, on(1)), kernel(second, on(21)), away(first, on(21))]
    assert until(two) == until(two, ["6.12-100.el10"]) == on(28)
    assert until([*two, kernel(fixed, on(22)), away(second, on(23))], [fixed], NINE) == on(23)


def test_back_after_a_removal_by_an_update_that_doesnt_say_of_what():
    history = [
        change("install", LAST, on(1), arch="noarch"), gone(LAST, on(2), arch="noarch"),
        change("install", FIX, on(3)), change("downgrade", NEW, on(28, 16), arch="noarch"),
    ]  # fmt: skip
    items = {
        "almalinux-release x86_64": {"manager": "rpm", "version": "10", "installed": on(25)},
        "brotli noarch": {"manager": "rpm", "version": NEW, "installed": on(28, 16)},
    }
    found = judge(BROTLI, TEN, items, [], NOW, True, history, [], True)
    assert found.exposed_until == on(28, 16)


def test_a_vendors_build_for_an_earlier_release_went_when_it_went():
    """A server that never had that release: what was there from its making wasn't taken by an
    upgrade, whatever the hour it was put on."""
    made = "2026-01-05T00:00:00+00:00"
    items = {"almalinux-release x86_64": {"manager": "rpm", "version": "9.9-1.el9"},
             "bash x86_64": {"manager": "rpm", "version": "5.1-8.el9"}}  # fmt: skip
    items = {key: item | {"installed": made} for key, item in items.items()}
    for came in (made, "2026-01-04T23:00:00+00:00", "2026-01-05T01:00:00+00:00"):
        history = [change("install", "1.0.9-1.el8", came)]
        found = judge(BROTLI, NINE, items, [], NOW, True, history, [], True)
        assert (found.exposed_until, found.fix_source) == (NOW.isoformat(), "unseen")
    # Nor was a fix that came between two of its builds: it was there by the second's line.
    history = [change("install", "1.0.9-1.el8", on(21)), change("upgrade", LAST, on(25), FIX)]
    items["brotli x86_64"] = {"manager": "rpm", "version": LAST, "installed": on(25)}
    found = judge(BROTLI, NINE, items, [], NOW, True, history, [], True)
    assert (found.exposed_until, found.fix_time_exact) == (on(25), False)


def test_one_from_just_before_the_upgrade_needs_a_sign_that_there_was_one():
    shortly = [change("install", OLD, on(28))]
    assert judged(shortly).exposed_until == NOW.isoformat()
    core = change("install", "5.1-9.el9", on(20), name="bash")
    assert judged([core, *shortly]).exposed_until == on(28, 1)
    earlier = [(datetime(2026, 10, 24, tzinfo=UTC), {}, "rhel:9")]
    assert judged(shortly, earlier=earlier).exposed_until == on(28, 1)


def test_a_build_for_nine_put_on_after_the_upgrade_wasnt_taken_by_it():
    core = change("install", "5.1-9.el9", on(20), name="bash")
    assert judged([core, change("install", OLD, on(29))]).exposed_until == NOW.isoformat()


def test_a_fix_between_two_builds_for_different_releases_is_dated_by_the_second():
    """The first isn't one the pack covers, and nothing shows an upgrade between them."""
    some = pack(entry("rhel:9", "brotli", FIX, "1.0.9*"), other_builds="not_affected")
    items = {"almalinux-release x86_64": {"manager": "rpm", "version": "9.9", "installed": on(21)},
             "brotli x86_64": {"manager": "rpm", "version": LAST, "installed": on(25)}}  # fmt: skip
    history = [change("install", "0.5-1.el8", on(21)), change("upgrade", LAST, on(25), FIX)]
    found = judge(some, NINE, items, [], NOW, True, history, [], True)
    assert (found.exposed_until, found.fix_time_exact) == (on(25), False)


# --- A package's own install time, which root can set -------------------------------------------


def set_back(history, to, earlier=(), host=NINE):
    """The fixed version is installed, with no line for it, and says that it came at `to`."""
    when = datetime.fromisoformat(to).timestamp()
    items = {"brotli x86_64": {"manager": "rpm", "version": FIX, "installed": when}}
    return judge(BROTLI, host, items, [], NOW, True, history, list(earlier), True)


def test_a_fix_isn_t_dated_before_the_last_vulnerable_version():
    history = [change("install", "0:1-1.el9", on(1), name="zz"), change("install", OLD, on(22))]
    assert set_back(history, on(25)).exposed_until == on(25)
    found = set_back(history, on(2))
    assert (found.exposed_until, found.fix_time_exact) == (NOW.isoformat(), False)
    # By the first collection since that has the fixed version; not by one from before.
    listing = {"brotli x86_64": {"manager": "rpm", "version": FIX}}
    seen = [(datetime.fromisoformat(on(day)), listing, "rhel:9") for day in (5, 27)]
    assert set_back(history, on(2), seen).exposed_until == on(27)
    # A line that says when it was fixed, if not to the version there now.
    history.append(change("upgrade", LAST, on(23), OLD))
    assert set_back(history, on(2)).exposed_until == on(23)


def test_a_release_package_s_install_time_in_year_1_doesn_t_stop_the_analysis():
    first = datetime(1, 1, 1, tzinfo=UTC).timestamp()
    items = {
        "brotli x86_64": {"manager": "rpm", "version": NEW, "installed": first},
        "almalinux-release x86_64": {
            "manager": "rpm",
            "version": "10.3-15.el10",
            "installed": first,
        },
    }
    history = [change("install", OLD, on(1)), change("upgrade", FIX, on(22))]
    assert judge(BROTLI, TEN, items, [], NOW, True, history, [], True).status == FIXED
    # One of the release before, which nothing says was taken away.
    del items["brotli x86_64"]
    found = judge(BROTLI, TEN, items, [], NOW, True, [change("install", OLD, on(22))], [], True)
    assert found.exposed_until is not None
