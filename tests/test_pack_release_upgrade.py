"""Dating a fix across an Ubuntu release upgrade, and across a removal
(plans/release-upgrade-exposure-plan-2026-12-29.md). Versions are of the shapes a real upgrade
from 24.04 to 26.04 left in dpkg's log; the packages' fixes and the times are made up."""

import time
from datetime import UTC, datetime

import pytest
from test_pack_format import GOOD
from test_pack_mitigation import V5, V6, V7, event

from checker.packs.exposure import CANT_JUDGE, FIXED, VULNERABLE, _base_files_release, judge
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
        + f'      fixed: "{fixed}"\n'
        + ("      native: true\n" if native else "")
        + "      source: https://example.org/notice\n"
    )


def pack(*entries):
    """The format tests' pack, with these entries in place of its own."""
    start, rest = GOOD.split("  packages:\n")
    _, end = rest.split("  stale_code:")
    text = f"{start}  packages:\n{''.join(entries)}  other_builds: cant_judge\n  stale_code:{end}"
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
    ("another change is missing", [base_files(on(1), "12ubuntu4", "12ubuntu4.7"), base_files()]),
    ("not the release it has now", [base_files(), base_files(AFTER, "14ubuntu6.3", "14.2ubuntu2")]),
    ("too many to be true", [
        base_files(f"2026-10-02T{n:02}:00:00+00:00", *pair)
        for n in range(20)
        for pair in [("13ubuntu10", "14ubuntu6") if n % 2 else ("14ubuntu6", "13ubuntu10")]
    ]),
]  # fmt: skip


@pytest.mark.parametrize("changes", [c for _, c in CUT], ids=[name for name, _ in CUT])
def test_when_the_release_cant_be_told_it_is_judged_as_the_release_now(changes):
    history = sorted(
        [
            event("upgrade", LAST, on(22), OLD, name=FPM),
            *changes,
            event("upgrade", NEW, on(29), LAST, name=FPM),
        ],
        key=lambda h: h["time"],
    )
    assert judged(PHP, FPM, NEW, history).exposed_until == on(29)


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
    history = [event("remove", None, on(24), V5), event("install", V6, on(27))]
    good = read(GOOD.encode())
    assert judged(good, "php8.3-fpm", V6, history, NOBLE).exposed_until == on(24)
    # With part of the history missing, something vulnerable may have been there in between.
    partial = judged(good, "php8.3-fpm", V6, history, NOBLE, whole=False)
    assert partial.exposed_until == on(27)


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
        event("upgrade", V6, on(27, 1), V5, name=other),
    ]
    found = judged(read(GOOD.encode()), "php8.3-fpm", V6, history, NOBLE)
    assert found.exposed_until == on(27)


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
