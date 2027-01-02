"""A package fixed before its first change in the package history (issue #555)."""

from datetime import UTC, datetime

import pytest
import test_pack_rhel_history as rhel
from test_pack_format import GOOD
from test_pack_mitigation import V5, V6, V7, event
from test_pack_release_upgrade import (
    NOBLE,
    NOW,
    RESOLUTE,
    base_files,
    entry,
    installed,
    judged,
    on,
    pack,
)
from test_pack_rhel_history import FIX, LAST, NEW, NINE, OLD, TEN, change

from checker.checks.packs import _was_exposed
from checker.packs.exposure import FIXED, judge
from checker.packs.format import read

PHP, FPM = read(GOOD.encode()), "php8.3-fpm"
START = event("install", "1", on(21), name="zz")  # the first line the history has
UPDATE = event("upgrade", V7, on(26), V6)  # both versions are fixed


def start_at(day):
    return START | {"time": on(day)}


def test_its_first_change_replaced_a_fixed_version():
    found = judged(PHP, FPM, V7, [START, UPDATE], NOBLE)
    assert (found.status, found.exposed_until, found.fix_time_exact, found.fix_source) == (
        FIXED, on(21), False, "history")  # fmt: skip
    said = _was_exposed(found, "x", "pack:x", NOW.isoformat()).summary
    assert (
        "until it was fixed or removed, by 2026-10-21T00:00 at the latest (before the package"
        " history says when): at most" in said
    )
    # The history starts before the threat did.
    found = judged(PHP, FPM, V7, [start_at(1), UPDATE], NOBLE)
    assert (found.status, found.share, found.exposed_until) == (FIXED, 0.0, None)


def test_a_vulnerable_version_replaced_dates_it_as_before():
    found = judged(PHP, FPM, V7, [START, event("upgrade", V7, on(26), V5)], NOBLE)
    assert (found.exposed_until, found.fix_time_exact) == (on(26), True)
    later = [START, event("upgrade", V6, on(23), V5), UPDATE]
    found = judged(PHP, FPM, V7, later, NOBLE)
    assert (found.exposed_until, found.fix_time_exact) == (on(23), True)
    worse = [START, UPDATE, event("downgrade", V5, on(27), V7), event("upgrade", V7, on(28), V5)]
    found = judged(PHP, FPM, V7, worse, NOBLE)
    assert found.packages[0].fixed_since == on(28)
    assert (found.exposed_until, found.fix_time_exact) == (on(28), True)


def test_a_history_with_a_part_missing_says_only_by_when():
    found = judged(PHP, FPM, V7, [START, UPDATE], NOBLE, whole=False)
    assert (found.exposed_until, found.fix_time_exact, found.fix_source) == (
        on(26), False, "unseen")  # fmt: skip


def test_a_fix_with_no_line_of_its_own_between_two_changes():
    """Each change says what it replaced, and they don't fit: a line is missing."""
    history = [event("install", V5, on(1)), event("upgrade", V7, on(26), V6)]
    found = judged(PHP, FPM, V7, history, NOBLE)
    assert (found.exposed_until, found.fix_time_exact, found.fix_source) == (
        on(26), False, "unseen")  # fmt: skip


def test_the_last_change_isnt_to_the_version_installed():
    found = judged(PHP, FPM, "8.3.6-0ubuntu0.24.04.9", [START, UPDATE], NOBLE)
    assert found.exposed_until == "2026-10-28T12:30:00+00:00"  # its install time


@pytest.mark.parametrize("name", [f"{FPM} amd64", f"{FPM} i386", "other amd64"])
@pytest.mark.parametrize(("day", "until"), [(20, 21), (24, 26), (27, 21)])
def test_an_earlier_collection_that_shows_it_vulnerable_is_believed(name, day, until):
    """Between the history's start and the change. Before, the fix came by the start; after, the
    line can't be true: then it's by the install time, or by now for one that is gone."""
    earlier = [(datetime(2026, 10, day, tzinfo=UTC), {name: {"manager": "dpkg", "version": V5}},
                "ubuntu:24.04")]  # fmt: skip
    until = on(21 if name.startswith("other") else until)
    if day == 20 and name.endswith("i386"):
        until = on(26)  # gone with no line, and the install time shows that the history lacks one
    if day == 27 and not name.startswith("other"):
        until = "2026-10-28T12:30:00+00:00" if name.endswith("amd64") else NOW.isoformat()
    found = judged(PHP, FPM, V7, [START, UPDATE], NOBLE, earlier)
    assert (found.exposed_until, found.fix_time_exact) == (until, False)
    earlier[0][1][name]["version"] = "8.3.6-0 odd"  # can't be judged
    assert judged(PHP, FPM, V7, [START, UPDATE], NOBLE, earlier).exposed_until == until
    earlier[0][1][name]["version"] = V6
    assert judged(PHP, FPM, V7, [START, UPDATE], NOBLE, earlier).exposed_until == on(21)


def test_a_service_is_compared_with_the_first_change():
    """In case the log lacks the fix's own line: one started before it may run old code."""
    for started, stale in ((on(20), True), (on(25), True), (on(27), False)):
        running = [{"pid": 7, "comm": "php-fpm8.3", "start_time": started}]
        found = judge(PHP, NOBLE, installed(FPM, V7), running, NOW, True, [START, UPDATE], [], True)
        assert bool(found.stale) is stale and found.share == pytest.approx(1.0 if stale else 0.1)


def test_a_change_of_architecture_reads_what_came_before_it():
    """So a service that started while the old one was vulnerable is still found."""
    history = [START, event("upgrade", V6, on(24), V5), event("upgrade", V7, on(26), V6)]
    history[-1]["fields"]["arch"] = "all"
    listing = {f"{FPM} all": installed(FPM, V7)[f"{FPM} amd64"]}
    running = [{"pid": 7, "comm": "php-fpm8.3", "start_time": on(22)}]
    found = judge(PHP, NOBLE, listing, running, NOW, True, history, [], True)
    assert [p["pid"] for p in found.stale] == [7]
    found = judge(PHP, NOBLE, listing, [], NOW, True, history, [], True)
    assert (found.exposed_until, found.fix_time_exact) == (on(24), True)


def test_a_log_from_the_servers_making_lacks_a_line_if_the_first_isnt_an_install():
    made = [event("install", "13ubuntu10.5", on(1), name="base-files"), UPDATE]
    found = judged(PHP, FPM, V7, made, NOBLE)
    assert (found.exposed_until, found.fix_source) == (on(26), "unseen")
    # Another release's base-files isn't a making.
    made[0] = base_files(on(23), "13ubuntu10.4", "13ubuntu10.5")
    assert judged(PHP, FPM, V7, made, NOBLE).exposed_until == on(23)


def with_others(history, *others):
    """Judged with other packages installed: each a name and a day."""
    listing = installed(FPM, V7, on(26))
    for name, when in others:
        listing |= installed(name, "1", when)
    return judge(PHP, NOBLE, listing, [], NOW, True, history, [], True).exposed_until


def test_a_package_installed_with_no_line_shows_a_hole_in_the_log():
    """dpkg.log was emptied, say, and its older copies weren't."""
    history = [START, event("upgrade", "3", on(25), "2", name="logged"), UPDATE]
    assert with_others(history) == on(21)
    assert with_others(history, ("nginx", on(23))) == on(26)
    assert with_others(history, ("logged", on(25))) == on(21)
    assert with_others(history, ("logged", on(24))) == on(21)  # the log is in local time
    assert with_others(history, ("logged", on(23, 23))) == on(26)
    # Outside the two times, it says nothing of what is between them.
    assert with_others(history, ("nginx", on(20)), ("apache2", on(28))) == on(21)
    # Another family's, or one of several installed side by side, has no line to miss.
    other = {
        "brotli x86_64": {"manager": "rpm", "version": "1", "installed": on(23)},
        "gpg-pubkey (none) 1": {"manager": "dpkg", "version": "1", "installed": on(23)},
    }
    listing = installed(FPM, V7, on(26)) | other
    found = judge(PHP, NOBLE, listing, [], NOW, True, history, [], True)
    assert found.exposed_until == on(21)


@pytest.mark.parametrize(
    ("name", "version", "came", "until"),
    [
        (FPM, V6, 23, 26),  # its own install, with no line
        ("curl", "1", 23, 26),  # another's, which today's listing doesn't show any more
        (FPM, V6, 1, 21),
        ("curl", "1", 25, 21),
    ],
)
def test_an_earlier_collections_listing_can_show_a_hole_too(name, version, came, until):
    history = [START, event("upgrade", "2", on(25), "1", name="curl"), UPDATE]
    listed = datetime(2026, 10, 24, 12, tzinfo=UTC), installed(name, version, on(came)), (
        "ubuntu:24.04")  # fmt: skip
    found = judge(PHP, NOBLE, installed(FPM, V7, on(26)), [], NOW, True, history, [listed], True)
    assert found.exposed_until == on(until)


def test_one_fixed_earlier_at_the_latest_leaves_the_last_ones_time_exact():
    old, fix, newer = "1-1ubuntu0.1", "2-5ubuntu0.1", "2-6ubuntu0.1"
    two = pack(entry("ubuntu:24.04", "aa", fix), entry("ubuntu:24.04", "bb", fix))
    listing = {**installed("aa", fix, on(24)), **installed("bb", newer, on(23))}

    def exact(last=old, start=START, **fields):
        before = event("upgrade", newer, on(23), fix, name="bb")
        before["fields"] |= fields
        history = [start, before, event("upgrade", fix, on(24), last, name="aa")]
        found = judge(two, NOBLE, listing, [], NOW, True, history, [], True)
        return found.exposed_until, found.fix_time_exact

    assert exact() == (on(24), True)
    # A time that could be off by hours may be after the other's.
    assert exact(time_uncertain=True) == (on(24), False)
    hazy = START | {"fields": START["fields"] | {"time_uncertain": True}}
    assert exact(start=hazy) == (on(24), False)
    # Both from before the history.
    assert exact(last=fix) == (on(21), False)


def test_one_that_is_gone_now_follows_the_same_rules():
    """Fixed before its first change, then removed: that is known only of a whole history."""
    logged = event("upgrade", "3", on(25), "2", name="logged")
    away = [event("upgrade", V7, on(26), V6), event("remove", None, on(27), V7)]

    def found(history, other=25, earlier=(), whole=True, listing=None):
        listing = installed("logged", "3", on(other)) if listing is None else listing
        return judge(PHP, NOBLE, listing, [], NOW, True, history, list(earlier), whole)

    def ends(*args, **kwargs):
        got = found(*args, **kwargs)
        return got.status, got.exposed_until, got.fix_time_exact, got.fix_source

    unsure = FIXED, on(26), False, "unseen"
    assert found([START, logged, *away]).share == 0.0
    assert ends([START, logged, *away], other=23) == unsure  # a hole
    assert ends([START, logged, *away], whole=False) == unsure
    made = event("install", "13ubuntu10.5", on(1), name="base-files")
    assert ends([made, *away], listing={}) == unsure
    # An earlier collection shows it vulnerable, or another package.
    seen = datetime(2026, 10, 24, tzinfo=UTC)
    assert ends([START, logged, *away], earlier=[(seen, installed(FPM, V5), "ubuntu:24.04")]) == (
        unsure)  # fmt: skip
    fine = found([START, logged, *away], earlier=[(seen, installed(FPM, V6), "ubuntu:24.04")])
    assert fine.share == 0.0
    # Settings of a vulnerable one: the line that took it away can be the missing one.
    settings = [START, logged, event("purge", None, on(26), V5)]
    assert ends(settings) == (FIXED, on(21), False, "history")
    assert ends(settings, other=23) == unsure


def test_one_gone_after_a_release_upgrade_follows_them_too():
    fixed = {"ubuntu:24.04": "8.3.6-0ubuntu0.24.04.9", "ubuntu:26.04": "8.5.4-0ubuntu1.1"}
    some = pack(entry("ubuntu:24.04", "php8.3-fpm", fixed["ubuntu:24.04"]),
                entry("ubuntu:26.04", "php8.5-fpm", fixed["ubuntu:26.04"]))  # fmt: skip
    logged = event("upgrade", "3", on(25), "2", name="logged")
    history = [START, logged, event("remove", None, on(26), fixed["ubuntu:24.04"]), base_files()]

    def until(other):
        listing = installed("logged", "3", other)
        got = judge(some, RESOLUTE, listing, [], NOW, True, history, [], True)
        return got.exposed_until, got.fix_source

    assert until(on(25)) == (on(21), "history")
    assert until(on(23)) == (on(26), "unseen")


def test_a_change_that_doesnt_follow_from_the_last_shows_a_hole_in_the_log():
    def until(*lines):
        start = START | {"fields": START["fields"] | {"name": "yy"}}
        return with_others([start, *lines, UPDATE])

    def zz(action, version, day, previous=None, arch="amd64"):
        found = event(action, version, on(day), previous, name="zz")
        found["fields"]["arch"] = arch
        return found

    assert until(zz("upgrade", "2", 23, "1"), zz("upgrade", "3", 25, "2")) == on(21)
    assert until(zz("upgrade", "2", 23, "1"), zz("upgrade", "4", 25, "3")) == on(26)
    assert until(zz("upgrade", "2", 23, "1"), zz("remove", None, 25, "3")) == on(26)
    assert until(zz("remove", None, 23, "1"), zz("upgrade", "3", 25, "2")) == on(26)
    # An update that failed is made again, and a purge or an install names what was there before.
    assert until(zz("upgrade", "2", 23, "1"), zz("upgrade", "2", 25, "1")) == on(21)
    gone = [zz("upgrade", "2", 22, "1"), zz("remove", None, 23, "2")]
    assert until(*gone, zz("purge", None, 24, "2"), zz("install", "2", 25, "1.5")) == on(21)
    assert until(*gone, zz("purge", None, 24, "1.5")) == on(21)
    # A reinstall is of the version that is there.
    assert until(zz("upgrade", "2", 23, "1"), zz("reinstall", "2", 25)) == on(21)
    assert until(zz("upgrade", "2", 23, "1"), zz("reinstall", "3", 25)) == on(26)
    # A second install with nothing that took the first away, unless the first had failed.
    assert until(zz("install", "2", 23), zz("install", "3", 25)) == on(26)
    assert until(zz("install", "2", 23), zz("install", "2", 25)) == on(21)
    assert until(zz("install", "2", 22), zz("remove", None, 23, "2"), zz("install", "3", 25)) == (
        on(21))  # fmt: skip
    # dpkg names the version of one that was left half installed.
    assert until(zz("install", "2", 23), zz("install", "3", 25, "2")) == on(21)
    # Each architecture has its own.
    assert until(zz("upgrade", "2", 23, "1"), zz("upgrade", "9", 25, "8", "i386")) == on(21)


def test_a_hole_after_the_change_or_before_the_start_doesnt_matter():
    late = [
        event("upgrade", "2", on(27), "1", name="zz"),
        event("upgrade", "4", on(28), "3", name="zz"),
    ]
    assert with_others([START | {"fields": START["fields"] | {"name": "yy"}}, UPDATE, *late]) == (
        on(21))  # fmt: skip


def test_later_holes_dont_cover_up_an_earlier_one():
    late = [event("upgrade", version, on(day), before, name=name)
            for name in ("xx", "yy")
            for day, version, before in ((27, "2", "1"), (28, "4", "3"))]  # fmt: skip
    history = sorted([START, UPDATE, *late], key=lambda line: line["time"])
    assert with_others(history) == on(21)
    assert with_others(history, ("nginx", on(23))) == on(26)


def test_settings_left_by_one_removed_before_the_history():
    """dpkg names their version when the package is installed again. It was gone by the start."""
    for before in (V5, V6):
        found = judged(PHP, FPM, V7, [START, event("install", V7, on(26), before)], NOBLE)
        assert (found.exposed_until, found.fix_time_exact, found.fix_source) == (
            on(21), False, "history")  # fmt: skip


def test_another_package_managers_history_says_nothing_of_this_ones():
    other = START | {"time": on(1), "fields": START["fields"] | {"manager": "rpm"}}
    assert judged(PHP, FPM, V7, [other, START, UPDATE], NOBLE).exposed_until == on(21)


def test_pacman_reinstalling_a_fixed_version():
    arch = {"os": {"id": "arch"}}
    some = pack(entry("arch", "brotli", "2-1"))

    def line(action, version, day, previous=None, name="brotli"):
        found = event(action, version, on(day), previous, name=name)
        found["fields"] = {k: v for k, v in found["fields"].items() if k != "arch"}
        found["fields"]["manager"] = "pacman"
        return found

    items = {"brotli x86_64": {"manager": "pacman", "version": "2-2", "installed": on(25)}}
    history = [line("install", "1", 21, name="zz"), line("reinstall", "2-2", 25)]
    found = judge(some, arch, items, [], NOW, True, history, [], True)
    assert (found.exposed_until, found.fix_time_exact) == (on(21), False)
    history[1:1] = [line("install", "1-1", 22), line("upgrade", "2-2", 23, "1-1")]
    found = judge(some, arch, items, [], NOW, True, history, [], True)
    assert (found.exposed_until, found.fix_time_exact) == (on(23), True)


# --- The RHEL family -----------------------------------------------------------------------------

DNF_START = change("install", "1-1.el9", on(21), name="zz")


def on_rhel(history, version, host=NINE, core="2026-10-01T00:00:00+00:00"):
    """`core`: when a core package that is never updated was installed."""
    versions = {"filesystem": ("3-1.el10" if host is TEN else "3-1.el9", core),
                "brotli": (version, on(29))}  # fmt: skip
    items = {f"{name} x86_64": {"manager": "rpm", "version": version, "installed": when}
             for name, (version, when) in versions.items()}  # fmt: skip
    return judge(rhel.BROTLI, host, items, [], NOW, True, history, [], True)


def test_dnfs_history_starts_after_the_fix():
    """AlmaLinux's images have none: it starts with the first change made."""
    found = on_rhel([DNF_START, change("upgrade", LAST, on(26), FIX)], LAST)
    assert (found.exposed_until, found.fix_time_exact, found.fix_source) == (
        on(21), False, "history")  # fmt: skip
    # An older collection doesn't say what was replaced.
    found = on_rhel([DNF_START, change("upgrade", LAST, on(26))], LAST)
    assert (found.exposed_until, found.fix_time_exact, found.fix_source) == (
        on(26), False, "unseen")  # fmt: skip


def test_what_was_there_before_an_upgrade_isnt_known():
    """The version replaced came with release 10, whose first sign is from the 24th."""
    history = [DNF_START, change("upgrade", "1.1.0-8.el10_3", on(26), NEW)]
    found = on_rhel(history, "1.1.0-8.el10_3", TEN, on(24))
    assert (found.exposed_until, found.fix_time_exact, found.fix_source) == (
        on(24), False, "unseen")  # fmt: skip
    assert on_rhel(history, "1.1.0-8.el10_3", TEN, on(28)).exposed_until == on(26)
    assert on_rhel(history, "1.1.0-8.el10_3", TEN, on(2)).exposed_until == on(21)
    # Fixed on 9 when the history starts.
    nine = [DNF_START, change("upgrade", LAST, on(22), FIX)]
    assert on_rhel(nine, NEW, TEN, on(28)).exposed_until == on(21)


def test_dnf_changes_the_architecture_of_a_fixed_one():
    history = [change("install", OLD, on(1)), change("upgrade", FIX, on(23), OLD),
               change("upgrade", LAST, on(26), FIX, arch="noarch")]  # fmt: skip
    items = {"brotli noarch": {"manager": "rpm", "installed": on(26), "version": LAST}}
    found = judge(rhel.BROTLI, NINE, items, [], NOW, True, history, [], True)
    assert (found.exposed_until, found.fix_time_exact) == (on(23), True)
    # Another architecture's stays when one of them is installed for the first time.
    history[2] = change("install", LAST, on(26), FIX, arch="i686")
    items = {"brotli i686": {"manager": "rpm", "installed": on(26), "version": LAST}}
    found = judge(rhel.BROTLI, NINE, items, [], NOW, True, history, [], True)
    assert found.packages[0].fixed_since == on(26)


def test_another_architectures_first_line_isnt_this_ones():
    """Both are installed. Only x86_64's came by a line: i686's was there before."""
    history = [change("install", "1-1.el9", on(21), name="zz"), change("install", FIX, on(23)),
               change("upgrade", LAST, on(25), FIX, arch="i686")]  # fmt: skip
    items = {"brotli x86_64": (FIX, on(23)), "brotli i686": (LAST, on(25)),
             "filesystem x86_64": ("3-1.el9", on(1))}  # fmt: skip
    items = {key: {"manager": "rpm", "version": version, "installed": when}
             for key, (version, when) in items.items()}  # fmt: skip
    found = judge(rhel.BROTLI, NINE, items, [], NOW, True, history, [], True)
    assert (found.exposed_until, found.fix_source) == (on(21), "history")


def test_an_architecture_that_replaced_two_versions_says_neither():
    """dnf's history had two, so the collection names none of them: one can have been vulnerable."""
    history = [change("install", "1-1.el9", on(1), name="zz"), change("install", FIX, on(23)),
               change("upgrade", LAST, on(26), arch="noarch")]  # fmt: skip
    items = {"brotli noarch": {"manager": "rpm", "version": LAST, "installed": on(26)}}
    found = judge(rhel.BROTLI, NINE, items, [], NOW, True, history, [], True)
    assert (found.exposed_until, found.fix_time_exact) == (on(26), False)


def test_dnfs_history_lacks_what_rpm_did():
    """An rpm put on without dnf, or a dnf that was killed: the package's install time tells."""
    history = [DNF_START, change("upgrade", LAST, on(26), FIX)]
    versions = {"brotli": (LAST, 26), "filesystem": ("3-1.el9", 1), "curl": ("8-1.el9", 24)}
    items = {f"{name} x86_64": {"manager": "rpm", "version": version, "installed": on(day)}
             for name, (version, day) in versions.items()}  # fmt: skip
    found = judge(rhel.BROTLI, NINE, items, [], NOW, True, history, [], True)
    assert (found.exposed_until, found.fix_source) == (on(26), "unseen")


def test_what_an_upgrade_to_ten_did_isnt_a_hole():
    """It put every package on with no line for any."""
    newer = "1.1.0-8.el10_3"
    bash = change("upgrade", "5.1-9.el9", on(22), "5.1-8.el9", name="bash")
    history = [DNF_START, bash, change("upgrade", "5.2-2.el10", on(26), "5.2-1.el10", name="bash"),
               change("upgrade", newer, on(28), NEW)]  # fmt: skip
    versions = {"brotli": (newer, on(28)), "filesystem": ("3-1.el10", on(24)),
                "curl": ("8-1.el10", on(24, 1)), "bash": ("5.2-2.el10", on(26))}  # fmt: skip

    def until():
        items = {f"{name} x86_64": {"manager": "rpm", "version": version, "installed": when}
                 for name, (version, when) in versions.items()}  # fmt: skip
        return judge(rhel.BROTLI, TEN, items, [], NOW, True, history, [], True).exposed_until

    assert until() == on(24)
    versions["curl"] = ("8-1.el10", on(26))  # two days after it
    assert until() == on(28)
    # A short hole from before the upgrade doesn't end a longer one that lasts beyond it.
    versions["curl"] = ("8-1.el9", on(22, 12))
    assert until() == on(24)
    history.insert(2, change("upgrade", "1-4.el9", on(25), "1-3.el9", name="zz"))
    assert until() == on(28)


def test_one_architectures_install_isnt_the_first_of_the_package():
    """x86_64's was there before the history; i686's came since. One for all replaced both."""
    history = [change("install", "1-1.el9", on(21), name="zz"),
               change("install", FIX, on(23), arch="i686"),
               change("upgrade", LAST, on(26), FIX, arch="noarch")]  # fmt: skip
    items = {"brotli noarch": {"manager": "rpm", "version": LAST, "installed": on(26)}}
    found = judge(rhel.BROTLI, NINE, items, [], NOW, True, history, [], True)
    assert found.exposed_until == on(23)


@pytest.mark.parametrize("name", ["kernel-core", "kernel-ml"])  # Rocky's own, and ELRepo's
def test_kernels_side_by_side_arent_a_hole(name):
    kernel = [change("install", "5.14-3.el9", on(22), name=name),
              change("install", "5.14-4.el9", on(24), name=name),
              change("remove", None, on(24), "5.14-2.el9", name=name)]  # fmt: skip
    history = [DNF_START, *kernel, change("upgrade", LAST, on(26), FIX)]
    assert on_rhel(history, LAST).exposed_until == on(21)


def test_a_server_never_upgraded_has_no_upgrade_to_explain_a_hole():
    """Every core package was updated since, so the first sign of its release is from the 24th."""
    history = [DNF_START, change("upgrade", "3-1.el9", on(24), "3-0.el9", name="filesystem"),
               change("upgrade", LAST, on(26), FIX)]  # fmt: skip
    assert on_rhel(history, LAST, core=on(24)).exposed_until == on(24)
    versions = {"brotli": (LAST, on(26)), "filesystem": ("3-1.el9", on(24)),
                "curl": ("8-1.el9", on(24, 1))}  # fmt: skip
    items = {f"{name} x86_64": {"manager": "rpm", "version": version, "installed": when}
             for name, (version, when) in versions.items()}  # fmt: skip
    found = judge(rhel.BROTLI, NINE, items, [], NOW, True, history, [], True)
    assert found.exposed_until == on(26)


def test_a_release_package_from_the_last_year_there_is():
    """A day can't be added to its install time."""
    history = [change("upgrade", "5.1-9.el9", on(22), "5.1-8.el9", name="bash"),
               change("upgrade", NEW, on(26), FIX)]  # fmt: skip
    versions = {"brotli": (NEW, on(26)), "rocky-release": ("10-1.el10", 253402300700)}
    items = {f"{name} x86_64": {"manager": "rpm", "version": version, "installed": when}
             for name, (version, when) in versions.items()}  # fmt: skip
    found = judge(rhel.BROTLI, TEN, items, [], NOW, True, history, [], True)
    assert (found.status, found.exposed_until) == (FIXED, on(22))


def test_a_hole_from_before_an_upgrade_to_ten():
    """The version replaced on 10 was 9's, and fixed, so it was there before the upgrade."""
    history = [change("upgrade", "5.1-9.el9", on(21), "5.1-8.el9", name="bash"),
               change("upgrade", NEW, on(26), FIX)]  # fmt: skip
    versions = {"brotli": (NEW, on(26)), "filesystem": ("3-1.el10", on(24)),
                "curl": ("8-1.el9", on(1))}  # fmt: skip

    def until(*lines):
        items = {f"{name} x86_64": {"manager": "rpm", "version": version, "installed": when}
                 for name, (version, when) in versions.items()}  # fmt: skip
        changes = sorted([*history, *lines], key=lambda line: line["time"])
        return judge(rhel.BROTLI, TEN, items, [], NOW, True, changes, [], True).exposed_until

    assert until() == on(21)
    # The upgrade took it away, and it was put back.
    back = [change("install", "2-1.el9", on(22), name="yy"),
            change("install", "3-1.el10", on(25), name="yy")]  # fmt: skip
    assert until(*back) == on(21)
    versions["curl"] = ("8-1.el9", on(22, 12))  # by rpm itself
    assert until() == on(26)


def test_a_history_that_was_emptied_says_only_by_when():
    """Lines put back from an earlier check say nothing of the time until the new record starts
    (checker/package_log.py)."""
    replaced = event("upgrade", V6, on(24), V5)
    later = event("upgrade", V7, on(26), V6)
    made = [START, replaced, later]

    def found(history, unread=None):
        listing = {FPM: {"manager": "dpkg", "version": V7, "installed": on(26)}}
        return judge(
            PHP, NOBLE, listing, [], NOW, True, history, [], True, unread={"dpkg": unread or []}
        )

    whole, less = found(made), found([made[0], later])
    assert (whole.exposed_until, whole.fix_time_exact) == (on(24), True)
    assert less.exposed_until < whole.exposed_until  # what deleting the fix's line gained
    hole = [(datetime(2026, 10, 22, tzinfo=UTC), datetime(2026, 10, 25, tzinfo=UTC))]
    assert found([made[0], later], hole).fix_time_exact is False


def test_a_time_no_check_read_ends_where_the_history_goes_on():
    """Fixed before the history starts; of a time before that no check's history covers, the end is
    known: not the package's next line, much later. And another manager's says nothing here."""
    hole = [(datetime(2026, 10, 22, tzinfo=UTC), datetime(2026, 10, 23, tzinfo=UTC))]
    later = event("upgrade", V7, on(26), V6)
    listing = {FPM: {"manager": "dpkg", "version": V7, "installed": on(26)}}
    for manager, by in (("dpkg", on(23)), ("pacman", START["time"])):
        found = judge(
            PHP, NOBLE, listing, [], NOW, True, [START, later], [], True, unread={manager: hole}
        )
        assert (found.status, found.exposed_until) == ("fixed", by), manager


def test_an_install_time_set_back_before_a_check_that_saw_it_vulnerable():
    """The fix's own line, which no check had read yet, is gone too."""
    listing = {FPM: {"manager": "dpkg", "version": V6, "installed": on(3)}}
    seen = [
        (
            datetime(2026, 10, 24, tzinfo=UTC),
            {FPM: {"manager": "dpkg", "version": V5}},
            "ubuntu:24.04",
        )
    ]
    found = judge(PHP, NOBLE, listing, [], NOW, True, [START], seen, True)
    assert (found.exposed_until, found.fix_time_exact) == (NOW.isoformat(), False)


def listed(version, day=24, name=FPM):
    return (
        datetime(2026, 10, day, tzinfo=UTC),
        {name: {"manager": "dpkg", "version": version}},
        "ubuntu:24.04",
    )


def test_a_line_that_says_fixed_before_a_check_saw_it_vulnerable():
    """The real line, which no check had read, was deleted, and another written in its place."""

    def found(day, installed=26, seen=None):
        item = {FPM: {"manager": "dpkg", "version": V6, "installed": on(installed)}}
        history = [START, event("upgrade", V6, on(day), V5)]
        return judge(PHP, NOBLE, item, [], NOW, True, history, seen or [listed(V5)], True)

    honest = found(26)
    assert (honest.exposed_until, honest.fix_time_exact) == (on(26), True)
    forged = found(22)
    assert (forged.exposed_until, forged.fix_time_exact) == (on(26), False)  # by its install time
    forged = found(22, installed=22)  # set back too
    assert (forged.exposed_until, forged.fix_time_exact) == (NOW.isoformat(), False)
    assert found(22, 22, [listed(V5), listed(V6, 27)]).exposed_until == on(27)


def test_a_removed_package_that_a_check_saw_after_its_removal():
    def found(history, seen):
        return judge(PHP, NOBLE, {}, [], NOW, True, [START, *history], seen, True)

    seen = [listed(V5)]
    honest = found([event("remove", None, on(27), V5)], seen)
    assert (honest.exposed_until, honest.fix_time_exact) == (on(27), True)
    for history in ([event("remove", None, on(22), V5)], []):  # dated earlier; or no line at all
        forged = found(history, seen)
        assert (forged.exposed_until, forged.fix_time_exact) == (NOW.isoformat(), False)
        gone = (datetime(2026, 10, 28, tzinfo=UTC), {}, "ubuntu:24.04")  # it was gone at this one
        assert found(history, [*seen, gone]).exposed_until == on(28)
    assert found([], [listed(V6)]).share == 0.0  # fixed already
    # Its fix has a line, and its removal too.
    fixed = [event("upgrade", V6, on(25), V5), event("remove", None, on(27), V6)]
    assert found(fixed, seen).exposed_until == on(25)
