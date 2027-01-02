"""What earlier checks' package listings say of when a fix came, or a package went: root can write
the package history, but not those."""

import time
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from test_pack_fixed_before_history import FPM, PHP, START
from test_pack_mitigation import V5, V6, V7, event
from test_pack_release_upgrade import NOBLE, NOW, entry, installed, on, pack
from test_pack_rhel_history import BROTLI, FIX, NINE, OLD, change, gone
from test_package_log import context

from checker import assess, package_log
from checker.packs import versions
from checker.packs.exposure import judge
from checker.snapshot import Section, Snapshot

LATER = "8.3.6-0ubuntu0.24.04.9"
START = START | {"time": on(1)}  # before the window


def at(day, hour=0):
    return datetime(2026, 10, day, hour, tzinfo=UTC)


def seen(day, version=V5, hour=0, name=FPM, came=1):
    """One check's listing; with no version, one without the package."""
    return at(day, hour), installed(name, version, on(came)) if version else {}, "ubuntu:24.04"


def until(packages, history, earlier, with_pack=PHP, host=NOBLE, whole=True, **more):
    found = judge(with_pack, host, packages, [], NOW, True, history, earlier, whole, **more)
    return found.exposed_until, found.fix_time_exact


def test_a_line_dated_too_early_stays_disbelieved_at_later_checks():
    """Really fixed, or removed, on the 27th; the line says the 21st."""
    for packages, forged, after in (
        (installed(FPM, V7, on(21)), event("upgrade", V7, on(21), V5), seen(28, V7, came=21)),
        ({}, event("remove", None, on(21), V5), seen(28, None)),
    ):
        earlier = [seen(20), seen(26)]
        assert until(packages, [START, forged], earlier) == (NOW.isoformat(), False)
        assert until(packages, [START, forged], [*earlier, after]) == (on(28), False)
        more = [*earlier, after, (at(29), *after[1:])]  # the first of them without it
        for some in (more, more[::-1]):  # in any order
            assert until(packages, [START, forged], some) == (on(28), False)


def test_a_later_listing_from_before_it_was_vulnerable_again_says_nothing():
    history = [START, event("downgrade", V5, on(27), V7)]
    earlier = [seen(22), seen(25, V7)]
    assert until(installed(FPM, V7, on(28)), history, earlier) == (on(28), False)


def test_a_line_s_time_can_be_hours_off():
    """The fix was at 13:00 on the 22nd, its line says 06:00, and a check at 09:00 has the old."""

    def line(kind, version, day, previous):
        made = event(kind, version, at(day, 6).isoformat(), previous)
        return made | {"fields": made["fields"] | {"zone_assumed": True}}

    by = at(23, 8).isoformat(), False  # a day and two hours after its line
    first, fix = seen(22, hour=9), line("upgrade", V7, 22, V5)
    later = [START, fix, line("upgrade", LATER, 29, V7)]
    now = installed(FPM, LATER, at(29, 13).isoformat())
    assert until(now, later, [first]) == by
    assert until(now, later, [first, seen(28, V7, hour=9)]) == by
    came = at(22, 13).isoformat()
    assert until(installed(FPM, V7, came), [START, fix], [first]) == (came, False)
    # A check that already has the fix is earlier than a day and two hours after the line.
    checked = [first, seen(22, V7, hour=20)]
    assert until(now, later, checked) == (at(22, 20).isoformat(), False)
    assert until({}, [START, line("remove", None, 22, V5)], [first]) == by
    # No later than now.
    just = [START, line("upgrade", V7, 29, V5)]
    assert until(installed(FPM, V7, on(1)), just, [seen(29, hour=9)]) == (NOW.isoformat(), False)
    # dnf gives the time the whole update began, and its clock is certain.
    listing = {"brotli x86_64": {"manager": "rpm", "version": OLD, "installed": 1}}
    history = [change("install", "1-1.el9", on(1), name="zz"), gone(OLD, at(22, 8).isoformat())]
    earlier = [(at(22, 9), listing, "rhel:9")]
    assert until({}, history, earlier, BROTLI, NINE) == (at(23, 10).isoformat(), False)
    # Not when the package came later than its last line could mean.
    assert until(installed(FPM, V7, on(28)), [START, fix], [first]) == (on(28), False)


def test_a_fix_with_no_line_came_by_the_first_check_that_has_it():
    """Also when a later version is there now."""
    earlier = [seen(22), seen(25, V7), seen(27, V7)]
    now = installed(FPM, LATER, on(29))
    assert until(now, [START], earlier) == (on(25), False)
    # A history that isn't whole can lack a line for a vulnerable one between.
    assert until(now, [START], earlier, whole=False) == (on(29), False)


@pytest.mark.parametrize("day", [23, 26, 29])
def test_one_gone_before_the_history_starts(day):
    """Whatever else was installed before it, and however often it is checked."""
    history = [START | {"time": on(21)}]
    earlier = [seen(10), seen(day, None)]
    assert until(installed("zz", "2", on(21)), history, earlier) == (on(21), False)
    assert until({}, history, earlier, whole=False) == (on(day), False)
    missing = {"dpkg": [(at(10), at(24))]}
    assert until({}, history, earlier, unread=missing) == (on(day), False)


def test_the_history_can_t_move_the_listing_s_release():
    made = pack(*(entry(f"ubuntu:{r}.04", "libx", f"{v}.0-1ubuntu0.1")
                  for r, v in ((22, 1), (24, 2), (26, 3))))  # fmt: skip
    earlier = [seen(25, "2.0-1ubuntu0", name="libx")]
    forged = event("upgrade", "13ubuntu10.1", on(28), "12ubuntu4.1", name="base-files")
    for history in ([START], [START, forged]):
        assert until({}, history, earlier, made) == (NOW.isoformat(), False)


def test_a_version_the_pack_doesn_t_cover_took_its_place():
    made = pack(entry("ubuntu:24.04", FPM, V6, "8.3.6-0ubuntu*"), other_builds="not_affected")
    own = "8.3.99-1+own"
    now = installed(FPM, own, on(29))
    assert until(now, [START, event("upgrade", own, on(29), V5)], [seen(25)], made) == (
        on(29), True)  # fmt: skip
    for lines in ([], [event("upgrade", own, on(21), V5)]):  # the line deleted, or dated earlier
        assert until(now, [START, *lines], [seen(25)], made) == (on(29), False)


def test_a_listing_that_wasn_t_read_whole_doesn_t_say_it_was_gone():
    earlier = [seen(21), seen(25, None)]
    assert until({}, [START], earlier) == (on(25), False)
    assert until({}, [START], earlier, partial=[at(25)]) == (NOW.isoformat(), False)


def test_what_took_its_place_for_another_architecture():
    def listing(arch, version, came):
        return {f"brotli {arch}": {"manager": "rpm", "version": version, "installed": came}}

    for before, after, expected in (
        ("x86_64", "noarch", on(23)),
        ("noarch", "x86_64", on(23)),
        ("x86_64", "i686", NOW.isoformat()),  # both can be there
    ):
        earlier = [(at(21), listing(before, OLD, 1), "rhel:9")]
        now = listing(after, FIX, on(23))
        assert until(now, [], earlier, BROTLI, NINE, whole=False)[0] == expected, before
        # The history has the old one, but not the change: rpm by itself did it.
        there = change("install", OLD, on(2), arch=before)
        assert until(now, [there], earlier, BROTLI, NINE)[0] == expected, before
        assert until(now, [there], [], BROTLI, NINE)[0] == expected, before


LIB = installed("libx", "1-1", on(1))


@pytest.mark.parametrize("later", [(), (28,), (25, 28)])
def test_one_that_an_upgrade_left_ends_at_the_first_check_after_it(later):
    """A build that can't be judged, from a repository of its own, on a release that the pack says
    nothing of: it must not count for longer at each check."""
    made = pack(
        entry("ubuntu:22.04", "libx", "2-1ubuntu1", "*ubuntu*"), entry("ubuntu:24.04", FPM, V6)
    )
    earlier = [(at(21), LIB, "ubuntu:22.04"), *((at(day), LIB, "ubuntu:24.04") for day in later)]
    ended = on(min(later)) if later else NOW.isoformat()
    for history in ([START], []):
        assert until(LIB, history, earlier, made, whole=bool(history)) == (ended, False)


def test_a_version_not_covered_at_a_later_check_ends_it_then():
    made = pack(entry("ubuntu:24.04", FPM, V6, "8.3.6-0ubuntu*"), other_builds="not_affected")
    own = "8.3.99-1+own"
    earlier = [seen(21), seen(23, own)]
    assert until(installed(FPM, own, on(29)), [START], earlier, made) == (on(23), False)


@pytest.mark.parametrize("name", ["kernel-rt-core", "kernel-tools", "kernel-ml"])
def test_a_kernel_s_package_that_is_listed_by_name_only(name):
    made = pack(entry("rhel:9", name, "5.14.0-500.el9"))
    old, new = "5.14.0-400.el9", "5.14.0-503.el9"

    def listing(version, came):
        return {f"{name} x86_64": {"manager": "rpm", "version": version, "installed": came}}

    earlier = [(at(day), listing(old, 1), "rhel:9") for day in (20, 26)]
    forged = [change("install", "1", on(1), name="zz"), change("upgrade", new, on(21), old, name)]
    found = until(listing(new, on(21)), forged, earlier, made, NINE)
    assert found == (NOW.isoformat(), False)


def test_a_kernel_says_nothing_of_another():
    made = pack(entry("rhel:9", "kernel-core", "5.14.0-500.el9"))

    def listing(*versions):
        return {f"kernel-core x86_64 {v}": {"manager": "rpm", "version": v, "installed": on(d)}
                for v, d in versions}  # fmt: skip

    old, new = ("5.14.0-400.el9", 1), ("5.14.0-503.el9", 22)
    earlier = [(at(21), listing(old), "rhel:9"), (at(29), listing(new), "rhel:9")]
    lines = [change("install", "1", on(1), name="zz"),
             change("install", new[0], on(22), name="kernel-core")]  # fmt: skip
    assert until(listing(new), lines, earlier, made, NINE) == (on(29), False)
    assert until(listing(new), lines, earlier[:1], made, NINE) == (NOW.isoformat(), False)
    # Gone by the 25th, though another vulnerable one is there until the 27th.
    other = ("5.14.0-410.el9", 3)
    lines[1:1] = [change("install", v, on(d), name="kernel-core") for v, d in (old, other)]
    lines.append(change("remove", None, on(27), other[0], "kernel-core"))
    earlier = [(at(21), listing(old, other), "rhel:9"), (at(25), listing(other, new), "rhel:9"),
               (at(28), listing(new), "rhel:9")]  # fmt: skip
    assert until(listing(new), lines, earlier, made, NINE) == (on(27), True)


def test_one_put_back_after_it_was_away():
    """Removed on the 22nd, with a line a few hours off, and a fixed one put in on the 28th."""
    went = event("remove", None, at(22, 6).isoformat(), V5)
    back = event("install", V7, on(28))
    earlier = [seen(22, hour=9), seen(25, None)]
    now = installed(FPM, V7, on(28))
    assert until(now, [START, went, back], earlier) == (at(23, 8).isoformat(), False)
    assert until(now, [START, back], earlier) == (on(25), False)  # no line at all
    # Also if no check saw it away.
    assert until(now, [START, went, back], earlier[:1]) == (at(23, 8).isoformat(), False)
    early = event("remove", None, on(20), V5)  # too early for that: not believed
    assert until(now, [START, early, back], earlier[:1]) == (on(28), True)
    # Not if the check that lacks it wasn't whole.
    assert until(now, [START, back], earlier, partial=[at(25)]) == (on(28), True)


def test_a_line_for_another_architecture_can_t_hide_what_a_check_saw():
    """It would say that the one a check has vulnerable was replaced, and the fixed one is new."""
    new = event("install", V7, on(28))
    for kind, version, previous in (("remove", None, V6), ("upgrade", V7, V6)):
        other = event(kind, version, on(27), previous)
        other["fields"]["arch"] = "all"
        found = until(installed(FPM, V7, on(28)), [START, other, new], [seen(26)])
        assert found == (on(27), False), kind
    lines = [change("install", "1", on(1), name="zz"), gone(None, on(27), arch="noarch"),
             change("install", FIX, on(28))]  # fmt: skip
    now, then = ({"brotli x86_64": {"manager": "rpm", "version": version, "installed": came}}
                 for version, came in ((FIX, on(28)), (OLD, 1)))  # fmt: skip
    assert until(now, lines, [(at(26), then, "rhel:9")], BROTLI, NINE) == (on(27), False)


def test_an_rpm_gone_without_a_line_is_gone_by_the_check_that_shows_it():
    lines = [change("install", "1", on(1), name="zz"), change("install", OLD, on(2))]
    earlier = [(at(day), {}, "rhel:9") for day in (22, 27)]
    assert until({}, lines, earlier, BROTLI, NINE) == (on(22), False)
    assert until({}, lines, [], BROTLI, NINE) == (NOW.isoformat(), False)
    assert until({}, lines, earlier, BROTLI, NINE, partial=[at(22)]) == (on(27), False)


@pytest.mark.parametrize(("vulnerable", "most"), [(False, 3), (True, 120)])
def test_many_architectures_at_many_checks_take_little_work(monkeypatch, vulnerable, most):
    """Each answer on a version is kept. Counted, not timed: a busy or slow machine takes several
    times as long, and forgetting the answers only two or three times."""

    def listing(version):
        return {f"{FPM} a{n}": {"manager": "dpkg", "version": version} for n in range(200)}

    lines = [event("install", V7, at(28).replace(minute=n // 60, second=n % 60).isoformat())
             for n in range(200)]  # fmt: skip
    for n, one in enumerate(lines):
        one["fields"]["arch"] = f"a{n}"
    before = listing(V5 if vulnerable else V7)
    earlier = [(at(1 + n // 24, n % 24), before, "ubuntu:24.04") for n in range(52)]
    compared = []
    compare = versions._verrevcmp
    monkeypatch.setattr(versions, "_verrevcmp", lambda *two: compared.append(two) or compare(*two))
    until(listing(V7), [START, *lines], earlier)
    assert 0 < len(compared) < most * 200


def test_past_so_many_questions_the_answer_is_the_cautious_one(monkeypatch):
    """Two fixed packages that never were vulnerable: the history shows both as first installs."""
    lines = [event("install", V7, on(25)) for _ in "ab"]
    now = {}
    for one, arch in zip(lines, ("amd64", "i386"), strict=True):
        one["fields"]["arch"] = arch
        now[f"{FPM} {arch}"] = {"manager": "dpkg", "version": V7, "installed": on(25)}
    assert until(now, [START, *lines], []) == (None, False)
    monkeypatch.setattr("checker.packs.exposure._MOST_ASKED", 1)
    assert until(now, [START, *lines], [])[0] == on(25)


def test_many_listed_packages_of_one_name_take_little_time():
    listing = {f"{FPM} a{n}": {"manager": "dpkg", "version": V5} for n in range(10000)}
    lines = [
        event("upgrade", V7, at(2, n // 3600).replace(minute=n // 60 % 60).isoformat(), V6)
        for n in range(10000)
    ]
    started = time.monotonic()
    until({}, [START, *lines], [(at(24), listing, "ubuntu:24.04"), (at(25), listing, None)])
    assert time.monotonic() - started < 8


def test_every_check_since_the_baseline_has_its_say():
    """Not only the previous one and the baseline's; of the others, what a pack names."""

    def snapshot(version, complete=True):
        items = installed(FPM, version, on(1)) | installed("zz", "1", on(1))
        section = Section(items)
        section.complete = complete
        return Snapshot({}, {"packages": section, "host": Section(NOBLE)}, {})

    made = context([], [(30, []), (20, []), (10, []), (1, [])])
    checks = made.earlier_checks()
    kept = [snapshot(V5), snapshot(V5, complete=False), snapshot(V6), snapshot(V7)]
    for check, one in zip(checks, kept, strict=True):
        check.snapshot = lambda one=one: one
    made.earlier_checks = lambda: checks
    made.baseline_snapshot, made.previous_snapshot = kept[0], kept[3]
    made.packs = [SimpleNamespace(exposure=PHP.exposure)]
    listings, partial = assess._earlier_listings(made)
    told = {when: (sorted(items), release) for when, items, release in listings}
    both, one = [f"{FPM} amd64", "zz amd64"], [f"{FPM} amd64"]
    assert [told[c.collected] for c in checks] == [
        (names, "ubuntu:24.04") for names in (both, one, one, both)
    ]
    assert partial == [checks[1].collected]
    assert package_log.Check([], NOW, lambda: True).snapshot() is None
