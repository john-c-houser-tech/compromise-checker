"""Dating a fix across an Ubuntu release upgrade, and across a removal
(plans/release-upgrade-exposure-plan-2026-12-29.md). Versions are of the shapes a real upgrade
from 24.04 to 26.04 left in dpkg's log; the packages' fixes and the times are made up."""

import time
from datetime import UTC, datetime

import pytest
from test_pack_format import GOOD
from test_pack_mitigation import V5, V6, V7, event

from checker.packs.exposure import (
    CANT_JUDGE,
    FIXED,
    VULNERABLE,
    _base_files_release,
    _from_the_making,
    judge,
)
from checker.packs.format import read

NOBLE = {"os": {"id": "ubuntu", "version_id": "24.04"}}
RESOLUTE = {"os": {"id": "ubuntu", "version_id": "26.04"}}
NOW = datetime(2026, 10, 30, tzinfo=UTC)  # ten days into the window, from 2026-10-20
UPGRADE = "2026-10-28T12:00:00+00:00"
BEFORE, AFTER = "2026-10-28T11:30:00+00:00", "2026-10-28T12:30:00+00:00"
FPM = "php8.4-fpm"
OLD, FIX, LAST = (f"8.4.{n}-1+debsuryorg24.04.1+1" for n in (26, 27, 29))
NEW = "8.4.29-1+debsuryorg26.04.1+1"
NEW_OLD = "8.4.26-1+debsuryorg26.04.1+1"  # vulnerable, and built for 26.04


def entry(release, name, fixed, versions=None, native=False):
    return (
        f'    - release: "{release}"\n      binary_names: [{name}]\n'
        + (f'      versions: "{versions}"\n' if versions else "")
        + (f'      fixed: "{fixed}"\n' if fixed else "      fixed: null\n")
        + ("      native: true\n" if native else "")
        + "      source: https://example.org/notice\n"
    )


def pack(*entries, other_builds="cant_judge"):
    """The format tests' pack, with these entries in place of its own."""
    start, rest = GOOD.split("  packages:\n")
    _, end = rest.split("  stale_code:")
    text = (
        f"{start}  packages:\n{''.join(entries)}  other_builds: {other_builds}\n  stale_code:{end}"
    )
    return read(text.encode())


PHP = pack(
    *(entry(f"ubuntu:{r}", FPM, "8.4.27-1", f"*+*{r}*") for r in ("22.04", "24.04", "26.04"))
)
CERTS = pack(
    *(
        entry(f"ubuntu:{r}", "ca-certificates", f"20260816ubuntu0.{r}.1", "*", native=True)
        for r in ("24.04", "26.04")
    )
)
BROTLI = pack(
    entry("ubuntu:24.04", "libbrotli1", "1.1.0-2ubuntu0.1", "1.1.0-2*"),
    entry("ubuntu:26.04", "libbrotli1", "1.2.0-3ubuntu0.1", "1.2.0-3*"),
)


def base_files(when=UPGRADE, before="13ubuntu10.5", after="14ubuntu6.3"):
    return event("upgrade", after, when, before, name="base-files")


def on(day, hour=0):
    return f"2026-10-{day:02}T{hour:02}:00:00+00:00"


def installed(name, version, when=AFTER):
    return {
        f"{name} amd64": {
            "manager": "dpkg",
            "version": version,
            "installed": datetime.fromisoformat(when).timestamp(),
        }
    }


def judged(pack, name, version, history, host=RESOLUTE, earlier=(), whole=True):
    listing = installed(name, version) if version else {}
    return judge(pack, host, listing, [], NOW, True, history, list(earlier), whole)


# --- The release upgrade -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pack", "name", "versions"),
    [
        (PHP, FPM, (OLD, FIX, LAST, NEW)),
        (CERTS, "ca-certificates", ("20260601~24.04.1", "20260816ubuntu0.24.04.1",
                                    "20261130ubuntu0.24.04.1", "20261130ubuntu0.26.04.1")),
        (BROTLI, "libbrotli1", ("1.1.0-2build2", "1.1.0-2ubuntu0.1", "1.1.0-2ubuntu0.2",
                                "1.2.0-3ubuntu0.1")),
    ],
)  # fmt: skip
def test_a_fix_before_the_upgrade_keeps_its_date(pack, name, versions):
    old, fix, later, new = versions
    history = [
        event("upgrade", fix, on(22), old, name=name),
        event("upgrade", later, on(25), fix, name=name),
        base_files(),
        event("upgrade", new, AFTER, later, name=name),
    ]
    found = judged(pack, name, new, history)
    assert found.status == FIXED and found.fix_time_exact
    assert found.exposed_until == on(22) and found.share == pytest.approx(0.2)


def test_packages_the_upgrade_replaced_before_base_files():
    history = [
        event("upgrade", "1.1.0-2ubuntu0.1", on(22), "1.1.0-2build2", name="libbrotli1"),
        event("upgrade", "1.2.0-3ubuntu0.1", BEFORE, "1.1.0-2ubuntu0.1", name="libbrotli1"),
        base_files(),
    ]
    assert judged(BROTLI, "libbrotli1", "1.2.0-3ubuntu0.1", history).exposed_until == on(22)


def test_never_fixed_until_the_upgrade_is_exposed_until_it():
    history = [
        event("install", OLD, on(1), name=FPM),
        base_files(),
        event("upgrade", NEW, AFTER, OLD, name=FPM),
    ]
    found = judged(PHP, FPM, NEW, history)
    assert found.status == FIXED and found.exposed_until == AFTER


def test_a_downgrade_before_the_upgrade_starts_it_again():
    history = [
        event("upgrade", FIX, on(21), OLD, name=FPM),
        event("downgrade", OLD, on(23), FIX, name=FPM),
        event("upgrade", LAST, on(25), OLD, name=FPM),
        base_files(),
        event("upgrade", NEW, AFTER, LAST, name=FPM),
    ]
    assert judged(PHP, FPM, NEW, history).exposed_until == on(25)


def test_a_vulnerable_build_of_the_new_release_starts_it_again():
    history = [
        event("upgrade", FIX, on(21), OLD, name=FPM),
        base_files(on(23)),
        event("upgrade", NEW_OLD, on(23, 1), FIX, name=FPM),
        event("upgrade", NEW, on(27), NEW_OLD, name=FPM),
    ]
    assert judged(PHP, FPM, NEW, history).exposed_until == on(27)


def test_what_is_installed_now_is_judged_by_the_release_now():
    history = [event("upgrade", LAST, on(21), OLD, name=FPM), base_files()]
    found = judged(PHP, FPM, LAST, history)  # left behind by the upgrade: 24.04's build
    assert found.status == CANT_JUDGE and found.share == 1.0
    history = [event("upgrade", "20260816ubuntu0.24.04.1", on(21), name="ca-certificates"),
               base_files()]  # fmt: skip
    assert judged(CERTS, "ca-certificates", "20260816ubuntu0.24.04.1", history).status == VULNERABLE


@pytest.mark.parametrize("when", [BEFORE, AFTER, "2026-10-27T13:00:00+00:00", on(29)])
def test_on_the_day_of_the_upgrade_the_worse_answer_stands(when):
    """Fixed by 24.04's entry, vulnerable by 26.04's, and both cover it."""
    name, between = "ca-certificates", "20260816ubuntu0.24.04.9"
    history = sorted(
        [
            event("upgrade", between, when, "20260601~24.04.1", name=name),
            base_files(),
            event("upgrade", "20261130ubuntu0.26.04.1", on(29, 12), between, name=name),
        ],
        key=lambda h: h["time"],
    )
    found = judged(CERTS, name, "20261130ubuntu0.26.04.1", history)
    assert found.exposed_until == on(29, 12)


def test_two_upgrades_in_one_history():
    v22, v24 = "8.4.27-1+debsuryorg22.04.1+1", "8.4.28-1+debsuryorg24.04.1+1"
    history = [
        event("upgrade", v22, on(21), "8.4.26-1+debsuryorg22.04.1+1", name=FPM),
        base_files(on(24), "12ubuntu4.7", "13ubuntu10"),
        event("upgrade", v24, on(24, 1), v22, name=FPM),
        base_files(on(25), "13ubuntu10", "13ubuntu10.5"),  # an ordinary update
        base_files(),
        event("upgrade", NEW, AFTER, v24, name=FPM),
    ]
    assert judged(PHP, FPM, NEW, history).exposed_until == on(21)


def test_a_vulnerable_package_the_upgrade_took_away_was_exposed_until_then():
    """26.04's entries don't name it at all: before, nothing said it had been there."""
    both = pack(
        entry("ubuntu:24.04", "php8.3-fpm", V6, "8.3.6-0*"),
        entry("ubuntu:26.04", "php8.5-fpm", "8.5.4-0ubuntu1.5", "8.5.4-0*"),
    )
    history = [event("install", V5, on(1)), base_files(), event("remove", None, AFTER, V5)]
    found = judged(both, "php8.5-fpm", None, history)
    assert found.status == FIXED and found.removed_at == AFTER and found.exposed_until == AFTER


CUT = [
    ("no change of base-files", []),
    ("an unknown release", [base_files(before="13.3ubuntu6")]),
    ("not the release it has now", [base_files(), base_files(AFTER, "14ubuntu6.3", "14.2ubuntu2")]),
    ("too many to be true", [
        base_files(f"2026-10-23T{n:02}:00:00+00:00", *pair)
        for n in range(21)
        for pair in [("14ubuntu6", "13ubuntu10") if n % 2 else ("13ubuntu10", "14ubuntu6")]
    ]),
]  # fmt: skip


@pytest.mark.parametrize("changes", [c for _, c in CUT], ids=[name for name, _ in CUT])
def test_when_the_release_cant_be_told_it_is_judged_as_the_release_now(changes):
    history = sorted(
        [
            event("upgrade", LAST, on(21), OLD, name=FPM),
            *changes,
            event("upgrade", NEW, on(29), LAST, name=FPM),
        ],
        key=lambda h: h["time"],
    )
    assert judged(PHP, FPM, NEW, history).exposed_until == on(29)


def certs(**fixes):
    """ca-certificates, its entries covering any version, with each release's fix (r2404=...)."""
    return pack(
        *(
            entry(f"ubuntu:{r[1:3]}.{r[3:]}", "ca-certificates", f, "*", native=True)
            for r, f in fixes.items()
        )
    )


def test_a_missing_change_of_release_isnt_guessed_at():
    """22.04, then 24.04 with no line for it, then 26.04: a 24.04 build isn't 22.04's."""
    name = "ca-certificates"
    three = certs(r2204="20260801", r2404="20260820", r2604="20260825")
    history = [
        base_files(on(1), "12ubuntu4", "12ubuntu4.7"),
        event("upgrade", "20260810", on(21), "20260701", name=name),
        base_files(before="13ubuntu10"),
        event("upgrade", "20260825", AFTER, "20260810", name=name),
    ]
    assert judged(three, name, "20260825", history).exposed_until == AFTER


def test_a_version_that_may_be_an_unknown_releases_is_judged_as_the_release_now():
    """Around the change to 24.10, which no pack covers."""
    name, between, new = "ca-certificates", "20260816ubuntu0.24.04.9", "20260816ubuntu0.26.04.1"
    history = [
        event("upgrade", between, on(21), "20260601~24.04.1", name=name),
        base_files(on(21, 1), "13ubuntu10.5", "13.3ubuntu6"),
        base_files(on(25), "13.3ubuntu6", "14ubuntu6"),
        event("upgrade", new, on(27), between, name=name),
    ]
    assert judged(CERTS, name, new, history).exposed_until == on(27)


def test_the_old_releases_entries_have_no_say_in_what_is_the_new_releases():
    """24.04's fix sorts above 26.04's here: neither a later install nor the version there now
    is held to it."""
    name, first, new = "ca-certificates", "20260816ubuntu0.26.04.1", "20260816ubuntu0.26.04.2"
    higher = certs(r2404="20260901ubuntu0.24.04.1", r2604=first)
    history = [
        base_files(on(21)),
        event("upgrade", first, on(23), "20260601~24.04.1", name=name),
        event("upgrade", new, on(27), first, name=name),
    ]
    assert judged(higher, name, new, history).exposed_until == on(23)
    there = [event("upgrade", new, on(22), "20260601~24.04.1", name=name), base_files()]
    assert judged(higher, name, new, there).exposed_until == on(22)


def test_an_earlier_collection_is_judged_by_the_release_it_was_made_on():
    history = [base_files(), event("install", NEW, AFTER, name=FPM)]
    when = datetime(2026, 10, 21, tzinfo=UTC)
    fixed = [(when, installed(FPM, LAST), "ubuntu:24.04")]
    vulnerable = [(when, installed(FPM, OLD), "ubuntu:24.04")]
    unknown = [(when, installed(FPM, LAST), None)]
    assert judged(PHP, FPM, NEW, history, earlier=fixed).share == 0.0
    assert judged(PHP, FPM, NEW, history, earlier=vulnerable).exposed_until == AFTER
    assert judged(PHP, FPM, NEW, history, earlier=unknown).exposed_until == AFTER


@pytest.mark.parametrize(
    ("version", "release"),
    [("12ubuntu4.7", "ubuntu:22.04"), ("13ubuntu10", "ubuntu:24.04"),
     ("13ubuntu10.5", "ubuntu:24.04"), ("14ubuntu6.3", "ubuntu:26.04"),
     ("14.2ubuntu2.1", "ubuntu:26.10"), ("11ubuntu5.8", None),
     ("13ubuntu2.1", None), ("13.3ubuntu6", None), ("14ubuntu3", None), ("13ubuntu100", None),
     ("13ubuntu10.5+x", None), ("12.4+deb12u9", None), ("", None), (None, None)],
)  # fmt: skip
def test_the_release_base_files_names(version, release):
    assert _base_files_release(version) == release


# --- A removal -----------------------------------------------------------------------------------


def test_php_taken_away_for_the_upgrade_and_put_back():
    history = [
        event("upgrade", FIX, on(22), OLD, name=FPM),
        event("upgrade", LAST, on(28, 9), FIX, name=FPM),
        event("remove", None, BEFORE, LAST, name=FPM),
        base_files(),
        event("install", NEW, AFTER, LAST, name=FPM),  # dpkg names what was there: its settings
    ]
    found = judged(PHP, FPM, NEW, history)
    assert found.exposed_until == on(22) and found.removed_at is None and found.fix_time_exact


@pytest.mark.parametrize("previous", [V6, None])
def test_removed_while_fixed_and_put_back_fixed(previous):
    history = [
        event("upgrade", V6, on(22), V5),
        event("remove", None, on(24), V6),
        event("purge", None, on(24, 1), V6),
        event("install", V7, on(27), previous),
    ]
    found = judged(read(GOOD.encode()), "php8.3-fpm", V7, history, NOBLE)
    assert found.exposed_until == on(22)


def test_removed_while_vulnerable_and_put_back_fixed():
    history = [event("remove", None, on(24), V5), event("purge", None, on(24), V5),
               event("install", V6, on(27))]  # fmt: skip
    good = read(GOOD.encode())
    assert judged(good, "php8.3-fpm", V6, history, NOBLE).exposed_until == on(24)
    # With part of the history missing, something vulnerable may have been there in between.
    partial = judged(good, "php8.3-fpm", V6, history, NOBLE, whole=False)
    assert partial.exposed_until == on(27)
    # Not purged: dpkg names the version removed when it comes back, and it's taken as there.
    kept = [event("remove", None, on(24), V5), event("install", V6, on(27), V5)]
    assert judged(good, "php8.3-fpm", V6, kept, NOBLE).exposed_until == on(27)


def test_put_back_vulnerable_starts_it_again():
    history = [
        event("upgrade", V6, on(21), V5),
        event("remove", None, on(22), V6),
        event("install", V5, on(23)),
    ]
    good = read(GOOD.encode())
    assert judged(good, "php8.3-fpm", V5, history, NOBLE).status == VULNERABLE
    history.append(event("upgrade", V6, on(27), V5))
    assert judged(good, "php8.3-fpm", V6, history, NOBLE).exposed_until == on(27)


def test_another_vulnerable_package_while_it_was_away_starts_it_again():
    other = "libapache2-mod-php8.3"
    history = [
        event("upgrade", V6, on(21), V5),
        event("remove", None, on(22), V6),
        event("install", V5, on(23), name=other),
        event("install", V6, on(27)),
    ]
    found = judged(read(GOOD.encode()), "php8.3-fpm", V6, history, NOBLE)
    assert found.exposed_until == on(27)
    history.append(event("upgrade", V6, on(27, 1), V5, name=other))
    found = judged(read(GOOD.encode()), "php8.3-fpm", V6, history, NOBLE)
    assert found.exposed_until == on(27, 1)


def test_a_collection_while_it_was_away_that_listed_a_vulnerable_one_starts_it_again():
    history = [
        event("upgrade", V6, on(21), V5),
        event("remove", None, on(22), V6),
        event("install", V6, on(27)),
    ]
    good, name = read(GOOD.encode()), "php8.3-fpm"
    seen = installed(name, V5)
    away = [(datetime(2026, 10, 25, tzinfo=UTC), seen, "ubuntu:24.04")]
    before = [(datetime(2026, 10, 20, tzinfo=UTC), seen, "ubuntu:24.04")]
    assert judged(good, name, V6, history, NOBLE, away).exposed_until == on(27)
    assert judged(good, name, V6, history, NOBLE, before).exposed_until == on(21)


def test_a_log_made_to_be_slow_isnt():
    history = [event("upgrade", FIX, "2026-10-21T00:00:00+00:00", OLD, name=FPM)]
    for n in range(5000):
        when = f"2026-10-22T{n // 3600:02}:{n // 60 % 60:02}:{n % 60:02}+00:00"
        history += [event("remove", None, when, FIX, name=FPM),
                    event("install", FIX, when, name=FPM)]  # fmt: skip
    history += [base_files(), event("upgrade", NEW, AFTER, FIX, name=FPM)]
    started = time.monotonic()
    found = judged(PHP, FPM, NEW, history)
    assert found.status == FIXED and time.monotonic() - started < 5


# --- What the reviews found ----------------------------------------------------------------------

PHP83 = pack(
    entry("ubuntu:24.04", "php8.3-fpm", V6, "8.3.6-0*"),
    entry("ubuntu:26.04", "php8.5-fpm", "8.5.4-0ubuntu1.5", "8.5.4-0*"),
)


@pytest.mark.parametrize("odd", ["9999-12-31T12:00:00+00:00", "0001-01-01T00:00:00+00:00"])
@pytest.mark.parametrize("name", ["zz", FPM])
def test_a_date_at_the_end_of_time_doesnt_stop_the_analysis(odd, name):
    history = [
        event("upgrade", FIX, on(22), OLD, name=FPM),
        base_files(),
        event("upgrade", NEW, AFTER, FIX, name=FPM),
        event("install", FIX, odd, name=name),
        event("remove", None, odd, FIX, name=name),
    ]
    judged(PHP, FPM, NEW, history)


def test_a_log_that_starts_with_the_servers_making():
    """An image's log starts with base-files' own install: there was no release before it."""
    made = event("install", "13ubuntu10", on(21), name="base-files")
    history = [
        made,
        event("install", FIX, on(21, 1), name=FPM),
        base_files(before="13ubuntu10"),
        event("upgrade", NEW, AFTER, FIX, name=FPM),
    ]
    assert judged(PHP, FPM, NEW, history).share == 0.0
    history = [
        made,
        event("install", V5, on(21, 1)),
        base_files(before="13ubuntu10"),
        event("remove", None, AFTER, V5),
    ]
    assert judged(PHP83, "php8.5-fpm", None, history).exposed_until == AFTER
    del history[1]  # its own install isn't in the log
    assert judged(PHP83, "php8.5-fpm", None, history).exposed_until == AFTER


def test_an_old_releases_build_installed_after_the_upgrade_cant_be_judged():
    old, new = "1.1.0-2ubuntu0.2", "1.2.0-3ubuntu0.1"
    history = [
        base_files(on(21)),
        event("downgrade", old, on(25), new, name="libbrotli1"),
        event("upgrade", new, on(29), old, name="libbrotli1"),
    ]
    assert judged(BROTLI, "libbrotli1", new, history).exposed_until == on(29)


def test_a_change_of_release_dpkg_had_to_try_twice():
    history = [
        event("upgrade", FIX, on(22), OLD, name=FPM),
        base_files(),
        base_files("2026-10-28T12:05:00+00:00"),
        event("upgrade", NEW, AFTER, FIX, name=FPM),
    ]
    assert judged(PHP, FPM, NEW, history).exposed_until == on(22)


def test_purging_the_settings_left_behind_isnt_a_removal():
    long_gone = [event("remove", None, "2026-10-01T00:00:00+00:00", V5), base_files(on(22))]
    purged = [*long_gone, event("purge", None, on(29), V5)]
    assert judged(PHP83, "php8.5-fpm", None, purged).share == 0.0
    # Installed again in between, it was there until the second removal.
    again = [*long_gone, event("install", V5, on(23), V5), event("remove", None, on(25), V5),
             event("purge", None, on(29), V5)]  # fmt: skip
    assert judged(read(GOOD.encode()), "php8.3-fpm", None, again, NOBLE).exposed_until == on(25)
    straight = [again[0], again[2], event("purge", None, on(25), V5)]
    assert judged(read(GOOD.encode()), "php8.3-fpm", None, straight, NOBLE).exposed_until == on(25)
    # A purge with no removal before it: gone before the history starts, whenever that was.
    for start, share in ((1, 0.0), (22, 0.2)):
        alone = [event("install", "1", on(start), name="zz"), event("purge", None, on(25), V5)]
        found = judged(read(GOOD.encode()), "php8.3-fpm", None, alone, NOBLE)
        assert found.share == pytest.approx(share) and not found.removed_at
    # With part of the history missing, by then.
    found = judged(read(GOOD.encode()), "php8.3-fpm", None, alone, NOBLE, whole=False)
    assert found.exposed_until == on(25) and not found.fix_time_exact


def test_a_name_the_old_releases_entries_dont_have_is_judged_as_the_release_now():
    only_now = pack(
        entry("ubuntu:24.04", "php8.3-fpm", V6, "8.3.6-0*"),
        entry("ubuntu:26.04", FPM, "8.4.27-1", "*+*26.04*"),
    )
    history = [
        event("upgrade", FIX, on(22), OLD, name=FPM),
        base_files(),
        event("upgrade", NEW, AFTER, FIX, name=FPM),
    ]
    assert judged(only_now, FPM, NEW, history).exposed_until == AFTER
    # Taken away: a build it can't judge was there until then.
    gone = [event("install", LAST, on(1), name=FPM), event("remove", None, on(25), LAST, name=FPM),
            base_files()]  # fmt: skip
    assert judged(only_now, FPM, None, gone).exposed_until == on(25)


def test_a_version_no_release_covers_isnt_taken_as_fixed():
    history = [
        event("upgrade", "8.4.99-custom", on(22), OLD, name=FPM),
        base_files(),
        event("upgrade", NEW, AFTER, "8.4.99-custom", name=FPM),
    ]
    assert judged(PHP, FPM, NEW, history).exposed_until == AFTER
    gone = [event("install", "8.4.99-custom", on(1), name=FPM),
            event("remove", None, on(25), "8.4.99-custom", name=FPM), base_files()]  # fmt: skip
    assert judged(PHP, FPM, None, gone).exposed_until == on(25)


def test_a_version_whose_install_isnt_known_is_judged_by_every_release_it_can_have_been():
    name, there = "ca-certificates", "20260816ubuntu0.24.04.9"  # vulnerable by 26.04's entry
    new = "20261130ubuntu0.26.04.1"
    history = [base_files(on(23)), event("upgrade", new, on(27), there, name=name)]
    assert judged(CERTS, name, new, history).exposed_until == on(27)
    known = [event("upgrade", there, on(21), "20260601~24.04.1", name=name), *history]
    assert judged(CERTS, name, new, known).exposed_until == on(21)


def test_each_architecture_has_its_own_installs():
    """The same build came for i386 on 26.04, which says nothing of when amd64's did."""
    name, both, new = "ca-certificates", "20260816ubuntu0.24.04.9", "20261130ubuntu0.26.04.1"
    other = event("install", both, on(25), name=name)
    other["fields"]["arch"] = "i386"
    history = [
        event("upgrade", both, on(21), "20260601~24.04.1", name=name),
        base_files(on(23)),
        other,
        event("upgrade", new, on(27), both, name=name),
    ]
    assert judged(CERTS, name, new, history).exposed_until == on(21)


def test_a_first_install_after_a_vulnerable_one_of_the_old_release_isnt_fresh():
    """24.04's php8.3-fpm was there, vulnerable, when 26.04's php8.5-fpm came."""
    history = [
        event("install", V5, on(1)),
        base_files(),
        event("install", "8.5.4-0ubuntu1.5", BEFORE, name="php8.5-fpm"),
        event("remove", None, AFTER, V5),
    ]
    history.sort(key=lambda h: h["time"])
    found = judged(PHP83, "php8.5-fpm", "8.5.4-0ubuntu1.5", history)
    assert not found.packages[0].fresh and found.exposed_until == AFTER


def test_the_limit_on_returns_is_for_all_the_packages_together():
    history = [event("upgrade", FIX, on(21), OLD, name=FPM)]
    for n in range(5000):
        when = f"2026-10-22T{n // 3600:02}:{n // 60 % 60:02}:{n % 60:02}+00:00"
        history += [event("remove", None, when, FIX, name=FPM),
                    event("install", FIX, when, name=FPM)]  # fmt: skip
    for one in history:
        del one["fields"]["arch"]  # as an old log's lines: they count for every architecture
    history += [base_files(), event("upgrade", NEW, AFTER, FIX, name=FPM)]
    del history[-1]["fields"]["arch"]
    listing = {f"{FPM} a{n}": installed(FPM, NEW)[f"{FPM} amd64"] for n in range(30)}
    started = time.monotonic()
    found = judge(PHP, RESOLUTE, listing, [], NOW, True, history, [], True)
    assert found.status == FIXED and time.monotonic() - started < 10


def test_an_analysis_takes_an_earlier_collections_release():
    """Through assess: the baseline was made on 24.04, with the fixed build, and says so."""
    from checker.assess import _exposures
    from checker.checks import Context
    from checker.events import Event
    from checker.snapshot import Section, Snapshot

    def snapshot(host, version):
        return Snapshot(
            {}, {"host": Section(dict(host)), "packages": Section(installed(FPM, version)),
             "package_history": Section({})}
        )  # fmt: skip

    history = [base_files(), event("install", NEW, AFTER, name=FPM)]
    events = [Event(h["time"], None, "software:/var/log/dpkg.log", h["type"], h["fields"])
              for h in history]  # fmt: skip
    for version, share in ((LAST, 0.0), (OLD, 0.85)):
        context = Context(
            host="h", bundle_id="b", events=events, snapshot=snapshot(RESOLUTE, NEW), packs=[PHP],
            collected_at="2026-10-30T00:00:00+00:00", baseline_time=on(21),
            baseline_snapshot=snapshot(NOBLE, version),
        )  # fmt: skip
        _exposures(context)
        assert context.exposures[0].share == pytest.approx(share, abs=0.01)


MOD = "libapache2-mod-php8.3"


def test_fixed_and_then_taken_away_by_the_upgrade_was_exposed_until_the_fix():
    """The review's worst: the fixed build's removal said nothing, so the exposure before its fix
    was lost."""
    history = [
        event("upgrade", V6, on(27), V5),
        base_files(),
        event("remove", None, AFTER, V6),
        event("install", "8.5.4-0ubuntu1.5", AFTER, name="php8.5-fpm"),
    ]
    for now in ("8.5.4-0ubuntu1.5", None):  # with 26.04's in its place, and with nothing
        found = judged(PHP83, "php8.5-fpm", now, history)
        assert found.status == FIXED and found.exposed_until == on(27)
        assert found.fix_time_exact and found.removed_at is None and found.fixed_at == on(27)


def test_fixed_before_the_history_and_taken_away_was_exposed_until_it_starts_at_the_latest():
    gone = [base_files(on(22)), event("remove", None, on(27), V6)]
    found = judged(PHP83, "php8.5-fpm", None, gone)
    assert found.exposed_until == on(22) and not found.fix_time_exact and not found.removed_at
    # Part of the history is missing: its first change is what's known.
    assert judged(PHP83, "php8.5-fpm", None, gone, whole=False).exposed_until == on(27)
    # A history from before the window says it was fixed all through it.
    longer = [event("install", "1", on(1), name="zz"), *gone]
    assert judged(PHP83, "php8.5-fpm", None, longer).share == 0.0
    # Only its settings were left: when it went isn't known, and nothing says it was vulnerable.
    left = [base_files(on(22)), event("purge", None, on(27), V6)]
    assert judged(PHP83, "php8.5-fpm", None, left).share == 0.0


def test_another_package_fixed_and_removed_while_the_first_was_away():
    history = [
        event("upgrade", V6, on(21), V5),
        event("remove", None, on(22), V6),
        event("upgrade", V6, on(25), V5, name=MOD),
        event("remove", None, on(26), V6, name=MOD),
        event("install", V7, on(27), V6),
    ]
    assert judged(read(GOOD.encode()), "php8.3-fpm", V7, history, NOBLE).exposed_until == on(25)


def test_each_architecture_is_a_package_of_its_own():
    """i386's removal, and its fix, say nothing of amd64's."""

    def i386(*args, **kwargs):
        made = event(*args, **kwargs)
        made["fields"]["arch"] = "i386"
        return made

    good = read(GOOD.encode())
    fixed_later = [event("upgrade", V6, on(21), V5), i386("upgrade", V6, on(25), V5),
                   i386("remove", None, on(26), V6)]  # fmt: skip
    assert judged(good, "php8.3-fpm", V6, fixed_later, NOBLE).exposed_until == on(25)
    # mod-php amd64 is there, vulnerable, when fpm first comes; i386's is gone.
    first = [event("install", V5, on(1), name=MOD), i386("install", V5, on(1), name=MOD),
             i386("remove", None, on(21), V5, name=MOD), event("install", V6, on(27))]  # fmt: skip
    assert not judged(good, "php8.3-fpm", V6, first, NOBLE).packages[0].fresh


def test_a_removal_keeps_the_date_only_with_the_whole_history():
    history = [
        event("upgrade", V6, on(21), V5),
        event("remove", None, on(22), V6),
        event("install", V7, on(28), V6),
    ]
    good = read(GOOD.encode())
    assert judged(good, "php8.3-fpm", V7, history, NOBLE).exposed_until == on(21)
    assert judged(good, "php8.3-fpm", V7, history, NOBLE, whole=False).exposed_until == on(28)
    # Another package an earlier collection had, vulnerable, and that nothing says was changed.
    listed = [(datetime(2026, 10, 21, 12, tzinfo=UTC), installed(MOD, V5), "ubuntu:24.04")]
    gone = judged(good, "php8.3-fpm", V7, history, NOBLE, listed)
    assert (gone.exposed_until, gone.fix_time_exact) == (NOW.isoformat(), False)
    changed = [*history[:2], event("upgrade", V6, on(23), V5, name=MOD), history[2]]
    assert judged(good, "php8.3-fpm", V7, changed, NOBLE, listed).exposed_until == on(23)


def test_a_new_releases_build_from_long_before_the_upgrade():
    """24.04's entry covers any version, and 26.04's builds sort above its fix."""
    name, early, new = "ca-certificates", "20260816ubuntu0.26.04.0", "20260816ubuntu0.26.04.1"
    history = [
        event("upgrade", early, on(22), "20260816ubuntu0.24.04.1", name=name),
        base_files(on(27)),
        event("upgrade", new, on(29), early, name=name),
    ]
    assert judged(CERTS, name, new, history).exposed_until == on(29)


def test_a_host_whose_listing_is_partial_had_what_its_history_says_was_fixed():
    from checker.assess import exposure_records

    history = [event("upgrade", V6, on(25), V5), event("remove", None, on(26), V6)]
    found = judge(read(GOOD.encode()), NOBLE, {}, [], NOW, False, history, [], True)
    assert found.status == CANT_JUDGE and exposure_records([found])[0]["judged"]


def test_the_settings_an_install_finds_arent_a_package_that_was_there():
    history = [
        event("remove", None, on(1), V5),
        event("install", V6, on(23), V5),
        event("remove", None, on(24), V6),
    ]
    assert judged(read(GOOD.encode()), "php8.3-fpm", None, history, NOBLE).share == 0.0


def test_a_fix_is_dated_exactly_only_by_a_whole_history():
    history = [event("upgrade", V6, on(23), V5), event("remove", None, on(24), V6)]
    good = read(GOOD.encode())
    for whole in (True, False):
        found = judged(good, "php8.3-fpm", None, history, NOBLE, whole=whole)
        assert found.exposed_until == on(23) and found.fix_time_exact is whole


def test_another_architecture_fixed_before_the_history_and_taken_away():
    """amd64's is installed, and was fixed first; when i386's was isn't known."""
    other = event("remove", None, on(27), FIX, name=FPM)
    other["fields"]["arch"] = "i386"
    history = [event("upgrade", FIX, on(21), OLD, name=FPM), other, base_files(),
               event("upgrade", NEW, AFTER, FIX, name=FPM)]  # fmt: skip
    assert judged(PHP, FPM, NEW, history).exposed_until == on(21)
    found = judge(PHP, RESOLUTE, installed(FPM, NEW), [], NOW, True, history[1:], [], False)
    assert found.exposed_until == AFTER
    first = [event("upgrade", FIX, on(21), OLD, name=FPM), other, base_files(),
             event("upgrade", NEW, AFTER, FIX, name=FPM)]  # fmt: skip
    partial = judge(PHP, RESOLUTE, installed(FPM, NEW), [], NOW, True, first, [], False)
    assert partial.exposed_until == on(27)


def test_a_vulnerable_package_gone_before_the_history_starts():
    """Only the settings it left tell of it: the next install names its version."""
    history = [
        event("upgrade", "1", on(22), "0", name="zz"),
        event("install", V6, on(23), V5),
        event("remove", None, on(24), V6),
    ]
    for host, more in ((NOBLE, []), (RESOLUTE, [base_files()])):
        found = judged(PHP83, "php8.3-fpm", None, [*history, *more], host)
        assert found.exposed_until == on(22) and not found.fix_time_exact


def test_already_fixed_when_the_history_starts_and_put_back_is_dated_to_its_start():
    history = [
        event("upgrade", "1", on(21), "0", name="zz"),
        event("upgrade", V7, on(26), V6),
        event("remove", None, on(27), V7),
        event("purge", None, on(27), V7),
        event("install", V7, on(28)),
    ]
    good = read(GOOD.encode())
    found = judged(good, "php8.3-fpm", V7, history, NOBLE)
    assert found.exposed_until == on(21) and not found.fix_time_exact
    longer = [event("upgrade", "1", on(1), "0", name="zz"), *history]
    assert judged(good, "php8.3-fpm", V7, longer, NOBLE).share == 0.0
    assert judged(good, "php8.3-fpm", V7, history, NOBLE, whole=False).exposed_until == on(28)
    # The same when its removal is the first the history says of it.
    removal = [history[0], event("remove", None, on(26), V7), history[-1]]
    found = judged(good, "php8.3-fpm", V7, removal, NOBLE)
    assert found.exposed_until == on(21) and not found.fix_time_exact
    assert judged(good, "php8.3-fpm", V7, removal, NOBLE, whole=False).exposed_until == on(28)
    # And the same if it was never removed (#555).
    assert judged(good, "php8.3-fpm", V7, history[:2], NOBLE).exposed_until == on(21)


@pytest.mark.parametrize(
    ("old_fix", "new_fix", "update"),
    [
        (None, "1.4-2ubuntu1", "1.4-2ubuntu1.1"),
        ("1.2-1ubuntu1.1", "1:1.4-2ubuntu1", "1:1.4-2ubuntu1.1"),
    ],
)
def test_what_the_upgrade_installed_is_judged_by_the_new_releases_entries(old_fix, new_fix, update):
    """The old release's entry covers any version, and has no fix, or one of another epoch."""
    old = entry("ubuntu:24.04", "libfoo1", old_fix or "null")
    if old_fix is None:
        old = old.replace('fixed: "null"', "fixed: null")
    history = [
        base_files(on(22)),
        event("upgrade", new_fix, on(22, 1), "1.2-1ubuntu1", name="libfoo1"),
        event("upgrade", update, on(29), new_fix, name="libfoo1"),
    ]
    two = pack(old, entry("ubuntu:26.04", "libfoo1", new_fix))
    assert judged(two, "libfoo1", update, history).exposed_until == on(22, 1)


@pytest.mark.parametrize("every", ["all", "noarch"])
def test_a_package_that_changes_from_all_to_one_architecture_is_one_package(every):
    came = event("install", V5, on(1), name=MOD)
    came["fields"]["arch"] = every
    history = [came, event("upgrade", V6, on(21), V5, name=MOD), event("install", V6, on(28))]
    assert judged(read(GOOD.encode()), "php8.3-fpm", V6, history, NOBLE).exposed_until == on(21)
    # And the other way: one for all of them takes the place of each.
    history = [event("install", V5, on(1), name=MOD), event("upgrade", V6, on(21), V5, name=MOD),
               event("install", V6, on(28))]  # fmt: skip
    history[1]["fields"]["arch"] = every
    assert judged(read(GOOD.encode()), "php8.3-fpm", V6, history, NOBLE).exposed_until == on(21)


def test_one_still_installed_that_the_new_releases_entries_dont_name_isnt_gone():
    history = [base_files(on(21)), event("upgrade", V7, on(28), V6)]
    found = judged(PHP83, "php8.3-fpm", V7, history, whole=False)
    assert found.status == "not affected" and found.share == 0.0


def test_the_report_says_the_history_starts_too_late_to_tell():
    from checker.checks.packs import _was_exposed

    gone = [base_files(on(22)), event("remove", None, on(27), V6)]
    found = judged(PHP83, "php8.5-fpm", None, gone)
    said = _was_exposed(found, "x", "pack:x", "2026-10-30T00:00:00+00:00").summary
    assert "until it was fixed or removed, by 2026-10-22T00:00 at the latest" in said
    assert "last install" not in said


@pytest.mark.parametrize("arch", [None, "all", "noarch"])
def test_a_change_logged_for_every_architecture_is_of_the_one_an_earlier_collection_listed(arch):
    changed = event("upgrade", V6, on(22), V5, name=MOD)
    del changed["fields"]["arch"]
    if arch:
        changed["fields"]["arch"] = arch
    history = [
        event("upgrade", V6, on(21), V5),
        changed,
        event("remove", None, on(23), V6),
        event("install", V6, on(28)),
    ]
    listed = [(datetime(2026, 10, 21, 12, tzinfo=UTC), installed(MOD, V5), "ubuntu:24.04")]
    found = judged(read(GOOD.encode()), "php8.3-fpm", V6, history, NOBLE, listed)
    assert found.exposed_until == on(22)


def test_what_a_servers_image_had_fixed_exposed_nothing():
    """The log starts as Ubuntu's images' do, inside the window: no server was there before."""
    made = [event("install", "3.6.3build1", on(21), name="base-passwd"),
            event("install", "13ubuntu10", on(21), name="base-files")]  # fmt: skip
    moved = base_files(before="13ubuntu10")
    good = read(GOOD.encode())
    gone = [*made, event("install", V6, on(21)), moved, event("remove", None, AFTER, V6)]
    assert judged(PHP83, "php8.5-fpm", None, gone).share == 0.0
    back = [*made, event("install", V6, on(21)), event("upgrade", V7, on(26), V6),
            event("remove", None, on(27), V7), event("install", V7, on(28))]  # fmt: skip
    assert judged(good, "php8.3-fpm", V7, back, NOBLE).share == 0.0
    # A log that starts with the image has its install: without it, lines are missing (#555).
    assert judged(good, "php8.3-fpm", V7, [*made, *back[3:]], NOBLE).exposed_until == on(26)
    settings = [*made, event("purge", None, on(25), V5)]
    assert judged(good, "php8.3-fpm", None, settings, NOBLE).share == 0.0
    # A vulnerable one in the image counts, and so does anything when lines are missing, or when
    # the log only begins somewhere before base-files.
    bad = [*made, event("remove", None, on(25), V5)]
    assert judged(good, "php8.3-fpm", None, bad, NOBLE).exposed_until == on(25)
    del gone[2]  # its install
    assert judged(PHP83, "php8.5-fpm", None, gone).exposed_until == AFTER
    assert judged(PHP83, "php8.5-fpm", None, gone, whole=False).exposed_until == AFTER
    later = [event("upgrade", "1", on(21), "0", name="zz"), *gone]
    assert judged(PHP83, "php8.5-fpm", None, later).exposed_until == on(21)


def test_the_history_dates_it_only_when_the_latest_fix_is_from_before_it():
    """One was fixed before the log starts and put back, the other fixed later, by the log."""
    history = [
        event("upgrade", "1", on(21), "0", name="zz"),
        event("upgrade", V6, on(24), V5, name=MOD),
        event("remove", None, on(26), V6),
        event("install", V6, on(28)),
    ]
    both = {**installed("php8.3-fpm", V6), **installed(MOD, V6)}
    found = judge(read(GOOD.encode()), NOBLE, both, [], NOW, True, history, [], True)
    assert found.exposed_until == on(24) and found.fix_source == "packages"


@pytest.mark.parametrize(
    ("first", "made"),
    [
        (event("install", "3.6.3build1", on(21), name="base-passwd"), True),
        (event("install", "2", on(21), "1", name="zz"), False),  # it found an older one's settings
        (event("upgrade", "2", on(21), name="zz"), False),  # with no version before, as dnf's are
        (event("remove", None, on(21), "1", name="zz"), False),
    ],
)
def test_a_history_that_starts_with_the_servers_making(first, made):
    base = event("install", "13ubuntu10", on(21), name="base-files")
    assert _from_the_making([first, base]) is made
    assert not _from_the_making([first]) and not _from_the_making([])


# --- What an upgrade leaves behind (issue #554) ---------------------------------------------------

LEFT, LEFT_OLD, LEFT_FIX = "php8.3-fpm", "8.3.6-0ubuntu0.24.04.5", "8.3.6-0ubuntu0.24.04.9"
MOVED = pack(  # 24.04 has PHP 8.3, 26.04 has 8.5
    entry("ubuntu:24.04", LEFT, LEFT_FIX),
    entry("ubuntu:26.04", "php8.5-fpm", "8.5.2-0ubuntu1.4"),
)
HELD = pack(
    entry("ubuntu:24.04", "libbrotli1", "1.1.0-2ubuntu0.1", "1.1.0-2*"),
    entry("ubuntu:26.04", "libbrotli1", "1.2.0-3ubuntu0.1", "1.2.0-3*"),
    other_builds="not_affected",
)
MADE_NOW = [event("install", "14ubuntu6", on(1), name="base-files")]


@pytest.mark.parametrize("history", [[base_files()], []], ids=["upgrade seen", "upgrade not seen"])
@pytest.mark.parametrize(
    ("pack", "name", "version"),
    [(MOVED, LEFT, LEFT_OLD), (HELD, "libbrotli1", "1.1.0-2build2")],
    ids=["not named", "named for other versions"],
)
def test_a_vulnerable_package_the_upgrade_left_cant_be_judged(pack, name, version, history):
    found = judged(pack, name, version, history)
    assert found.status == CANT_JUDGE and found.share == 1.0
    (package,) = found.packages
    assert "left from Ubuntu 24.04" in package.why and "on Ubuntu 26.04" in package.why


@pytest.mark.parametrize("history", [[base_files()], []], ids=["upgrade seen", "upgrade not seen"])
def test_a_fixed_package_the_upgrade_left_is_said_nothing_of(history):
    found = judged(MOVED, LEFT, LEFT_FIX, history)
    assert not found.packages and found.status != CANT_JUDGE


def test_a_build_of_the_release_now_isnt_taken_for_one_left_behind():
    """Synced from Debian, without Ubuntu's mark: 24.04's entry can't judge it, and needn't."""
    found = judged(HELD, "libbrotli1", "1.2.0-2build1", [base_files()])
    assert not found.packages
    # Older than 24.04's fix, but on a server that never had 24.04, or installed since it left it.
    plain = pack(
        entry("ubuntu:24.04", "tool", "2.0-1ubuntu0.1"), entry("ubuntu:26.04", "other", "1.0-1")
    )
    assert not judged(plain, "tool", "1.9-1", MADE_NOW).packages
    since = [base_files(), event("install", "1.9-1", on(30), name="tool")]
    assert not judged(plain, "tool", "1.9-1", since).packages
    assert judged(plain, "tool", "1.9-1", [base_files()]).status == CANT_JUDGE


def test_a_version_that_names_its_release_is_judged_by_that_one():
    three = pack(
        entry("ubuntu:22.04", "tool", "1.0-1ubuntu0.22.04.2"),
        entry("ubuntu:24.04", "tool", "2.0-1ubuntu0.24.04.2"),
        entry("ubuntu:26.04", "other", "1.0-1"),
    )
    assert not judged(three, "tool", "1.0-1ubuntu0.22.04.2", []).packages, "22.04's fix"
    found = judged(three, "tool", "1.0-1ubuntu0.22.04.1", [])
    assert "left from Ubuntu 22.04" in found.packages[0].why


def test_a_package_of_a_newer_release_isnt_one_left_behind():
    ahead = pack(
        entry("ubuntu:24.04", "other", "1.0-1"), entry("ubuntu:26.04", "tool", "2.0-1ubuntu1")
    )
    assert not judged(ahead, "tool", "1.9-1", [], host=NOBLE).packages


TOOL = pack(entry("ubuntu:24.04", "tool", "2.0-1ubuntu0.1"), entry("ubuntu:26.04", "other", "1-1"))
UNFIXED = pack(entry("ubuntu:24.04", "tool", None), entry("ubuntu:26.04", "other", "1-1"))


@pytest.mark.parametrize("history", [[base_files()], []], ids=["upgrade seen", "upgrade not seen"])
def test_a_version_that_names_the_release_now_wasnt_left_behind(history):
    """A PPA's build for 26.04 of what Ubuntu had in 24.04, however soon after the upgrade."""
    version = "1.9-0ubuntu1~26.04.1~ppa1"
    history = [*history, event("install", version, AFTER, name="tool")]
    assert not judged(TOOL, "tool", version, history).packages


@pytest.mark.parametrize(
    ("pack", "version"), [(UNFIXED, "3.0-1ubuntu1"), (TOOL, "2.0-1build1")], ids=["no fix", "below"]
)
def test_a_package_the_upgrade_itself_replaced_wasnt_left_behind(pack, version):
    history = [base_files(), event("upgrade", version, AFTER, "1.0-1ubuntu1", name="tool")]
    found = judged(pack, "tool", version, history)
    assert not found.packages
    assert found.share == pytest.approx(0.85, abs=0.01), "24.04's build was vulnerable till then"
    # With nothing to say when it came, a version below 24.04's fix can't be told from one left.
    assert judged(pack, "tool", version, [base_files()]).status == CANT_JUDGE


def test_one_installed_after_a_way_through_an_interim_release_wasnt_left_behind():
    steps = [base_files(on(21), "13ubuntu10.5", "13.3ubuntu6"),
             base_files(on(22), "13.3ubuntu6", "14ubuntu6")]  # fmt: skip
    since = event("install", "1.9-1", on(26), name="tool")
    assert not judged(TOOL, "tool", "1.9-1", [*steps, since]).packages
    left = judged(TOOL, "tool", "1.9-1", steps)
    assert left.status == CANT_JUDGE and "left from Ubuntu 24.04" in left.packages[0].why


def test_a_history_that_cant_judge_it_doesnt_clear_it():
    """24.04's entries name it for its own versions, 22.04's call this one vulnerable: more is
    known than without a history, and the answer isn't a better one."""
    three = pack(
        entry("ubuntu:22.04", "tool", "1.0-1ubuntu0.2", "1.0-*"),
        entry("ubuntu:24.04", "tool", "2.0-1ubuntu0.2", "2.0-*"),
        entry("ubuntu:26.04", "other", "1-1"),
    )
    for history in ([base_files()], []):
        found = judged(three, "tool", "1.0-1build1", history)
        assert found.status == CANT_JUDGE and "left from Ubuntu 22.04" in found.packages[0].why
    # One the history shows was fixed on the release it came with stays unsaid.
    fixed = pack(
        entry("ubuntu:22.04", "tool", "3.0-1"),
        entry("ubuntu:24.04", "tool", "2.0-1"),
        entry("ubuntu:26.04", "other", "1-1"),
    )
    assert not judged(fixed, "tool", "2.5-1", [base_files()]).packages


def test_the_newest_earlier_release_is_the_one_named():
    both = pack(
        entry("ubuntu:22.04", "tool", "2.0-1"),
        entry("ubuntu:24.04", "tool", "2.0-1"),
        entry("ubuntu:26.04", "other", "1-1"),
    )
    assert "left from Ubuntu 24.04" in judged(both, "tool", "1.9-1", []).packages[0].why


@pytest.mark.parametrize("more", [[], [base_files(before="13ubuntu10.4")]], ids=["none", "a gap"])
def test_a_history_from_the_making_with_the_upgrade_missing_doesnt_clear_it(more):
    """It says the server was made with 24.04, and this one has 26.04."""
    history = [event("install", "13ubuntu10", on(1), name="base-files"), *more]
    assert judged(MOVED, LEFT, LEFT_OLD, history).status == CANT_JUDGE


def test_a_release_whose_entry_doesnt_cover_the_version_has_no_say():
    """22.04's entry is for one other version, so naming 22.04 doesn't clear what 24.04's calls
    vulnerable."""
    narrow = pack(
        entry("ubuntu:22.04", "tool", "1.0-1ubuntu0.22.04.9", "1.0-1ubuntu0.22.04.5"),
        entry("ubuntu:24.04", "tool", "2.0-1ubuntu0.1"),
        entry("ubuntu:26.04", "other", "1-1"),
    )
    found = judged(narrow, "tool", "1.0-1ubuntu0.22.04.3", [base_files()])
    assert found.status == CANT_JUDGE and "left from Ubuntu 24.04" in found.packages[0].why


def test_one_updated_shortly_before_the_upgrade_can_be_one_left_behind():
    """An update of the old release's just before moving to the new one, or a package of the new
    one's put on before base-files: the history can't tell, so it isn't cleared."""
    update = event("upgrade", "1.9-1", BEFORE, "1.8-1", name="tool")
    assert judged(TOOL, "tool", "1.9-1", [update, base_files()]).status == CANT_JUDGE


@pytest.mark.parametrize("seen", [[base_files(on(21))], []], ids=["upgrade seen", "not seen"])
def test_a_package_left_behind_exposed_the_server_until_it_was_removed(seen):
    first = event("upgrade", "2-1", on(1), "1-1", name="unrelated")
    gone = event("remove", None, on(25), LEFT_OLD, name=LEFT)
    found = judged(MOVED, "unrelated", "2-1", [first, *seen, gone])
    assert found.status == FIXED and found.removed_at and found.share == pytest.approx(0.5)
    fixed = event("remove", None, on(25), LEFT_FIX, name=LEFT)
    assert judged(MOVED, "unrelated", "2-1", [first, *seen, fixed]).share == 0
    # An update of one the pack doesn't name for this release says nothing by itself.
    update = event("upgrade", "2.1-1", on(25), "1.9-1", name="tool")
    assert judged(TOOL, "unrelated", "2-1", [first, update]).share == 0


def test_a_package_left_behind_is_said_once_beside_a_fixed_one():
    listing = installed(LEFT, LEFT_OLD) | installed("php8.5-fpm", "8.5.2-0ubuntu1.4")
    found = judge(MOVED, RESOLUTE, listing, [], NOW, True, [base_files()], [], True)
    assert found.status == CANT_JUDGE and found.share == 1.0
    assert [(p.name, p.status) for p in found.packages] == [
        (LEFT, CANT_JUDGE), ("php8.5-fpm", FIXED),
    ]  # fmt: skip
    # A pack that can't judge builds it doesn't name says so in its own words, once.
    found = judged(BROTLI, "libbrotli1", "1.1.0-2build2", [base_files()])
    assert len(found.packages) == 1 and "left from" not in found.packages[0].why
