"""Lines of the package history that an earlier check read and this one doesn't find
(checker/package_log.py): reported by logs.cleared, and put back into the exposure."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from test_checks import of, snap

from checker import assess, package_log
from checker.checks import Context, run_checks
from checker.events import Event
from checker.snapshot import Section, Snapshot

NOW = datetime(2027, 1, 1, 12, tzinfo=UTC)
FILES = {"dpkg": "/var/log/dpkg.log", "rpm": "/var/lib/dnf/history.sqlite",
         "pacman": "/var/log/pacman.log"}  # fmt: skip


def ago(days):
    return NOW - timedelta(days=days)


def line(days, name="zlib", version="2", kind="upgrade", manager="dpkg", previous="1"):
    when, fields = ago(days).isoformat(), {"manager": manager, "name": name, "version": version}
    return Event(when, when, "software:x", f"package.{kind}", fields | {"previous": previous})


def whole(complete=True, **live):
    section = Section({})
    section.complete = complete
    return Snapshot({"masking_version": 6, "full": True}, {"package_history": section}, live)


def context(events, earlier, snapshot=None, read_whole=True, **more):
    """`earlier`: [(days ago, events)]; the first is the baseline, the last the previous check."""
    times = [ago(days).isoformat() for days, _ in earlier]
    return Context(
        host="web01", bundle_id="b2", events=list(events), snapshot=snapshot or whole(),
        earlier_events=lambda: [list(e) for _, e in earlier], earlier_times=lambda: times,
        earlier_checks=lambda: [
            package_log.Check(list(e), ago(days), lambda: read_whole) for days, e in earlier],
        baseline_time=times[0], previous_time=times[-1], collected_at=NOW.isoformat(), **more,
    )  # fmt: skip


def found(events, earlier, snapshot=None, **more):
    findings, ran = run_checks(context(events, earlier, snapshot, **more))
    assert not [r for r in ran if r["status"].startswith("failed")], ran
    return [(f.variant, f.band, f.new, f.summary) for f in of(findings, "logs.cleared")]


OLD, FIX, LATE = line(200, "bash"), line(20, "openssl", "3.1"), line(3, "curl", "8")


@pytest.mark.parametrize("manager", list(FILES))
def test_a_line_gone_from_among_others(manager):
    OLD, FIX, LATE = (  # noqa: N806
        line(200, "bash", manager=manager),
        line(20, "openssl", "3.1", manager=manager),
        line(3, "curl", "8", manager=manager),
    )
    path = FILES[manager]
    [(variant, band, new, said)] = found([OLD, LATE], [(10, [OLD, FIX])])
    assert (variant, band, new) == ("package_lines", "high", True)
    assert said == (
        f"{path}: 1 change(s) an earlier check read aren't there now, though older ones are:"
        " upgrade openssl 3.1 (2026-12-12)"
    )
    assert found([OLD, FIX, LATE], [(10, [OLD, FIX])]) == []
    # Later checks say so too, until the baseline is replaced; it isn't new then.
    [(_, _, new, _)] = found([OLD, LATE], [(10, [OLD, FIX]), (1, [OLD, LATE])])
    assert new is False
    assert found([OLD, LATE], [(2, [OLD, LATE]), (1, [OLD, LATE])]) == []


def test_one_line_deleted_and_read_by_several_checks_counts_once():
    [(_, _, _, said)] = found([OLD, LATE], [(10, [OLD, FIX]), (5, [OLD, FIX])])
    assert "1 change(s)" in said


def test_a_line_of_a_day_old_server():
    """All its lines are from the hour it was made in."""
    made = [line(1 - n / 100, name) for n, name in enumerate("abc")]
    assert [f[:2] for f in found([made[0], made[2]], [(0.5, made)])] == [("package_lines", "high")]


def test_what_isn_t_a_deleted_line():
    earlier = [(10, [OLD, FIX])]
    moved = line(20 - 14 / 24, "openssl", "3.1")  # the server's time zone changed
    assert found([OLD, moved], earlier) == []
    assert found([FIX, LATE], earlier) == []  # rotation dropped the oldest
    assert found([OLD, LATE], earlier, whole(complete=False)) == []  # not read whole
    assert found([OLD, LATE], earlier, snap()) == []  # not collected at all
    assert found([OLD], [(10, [])]) == []


def test_a_line_written_again_with_another_version():
    forged = line(20, "openssl", "3.0")
    assert [f[0] for f in found([OLD, forged], [(10, [OLD, FIX])])] == ["package_lines"]
    later = line(10, "openssl", "3.1")
    assert [f[0] for f in found([OLD, later], [(10, [OLD, FIX])])] == ["package_lines"]


def test_the_whole_record_gone():
    for events in ([], [LATE]):  # emptied; and begun anew
        [(variant, band, new, said)] = found(events, [(10, [OLD, FIX])])
        assert (variant, band, new) == ("package_record", "medium", True)
        assert "none of the 2 change(s) an earlier check read is there now" in said
        assert said.endswith("the newest: upgrade openssl 3.1 (2026-12-12)")
    gone = whole(complete=False, package_history_absent=True)
    assert [f[0] for f in found([], [(10, [OLD, FIX])], gone)] == ["package_record"]
    # Nothing changed for so long that rotation took the last line too.
    assert found([], [(250, [line(310)])]) == []


def test_records_that_aren_t_rotated_keep_their_oldest_lines():
    for manager, expected in (
        ("dpkg", []),
        ("rpm", ["package_record"]),
        ("pacman", ["package_record"]),
    ):
        old, late = line(200, manager=manager), line(3, "curl", manager=manager)
        assert [
            f[0]
            for f in found([late], [(10, [old, line(20, "curl", manager=manager)]), (2, [late])])
        ] == expected
    out = [line(399, manager="rpm"), line(3, "curl", manager="rpm")]  # past what is collected
    assert found(out[1:], [(2, out)]) == []


def test_one_manager_s_lines_say_nothing_of_another_s():
    pacman = line(300, "x", manager="pacman")
    [(variant, _, _, said)] = found([pacman], [(10, [pacman, OLD, FIX])])
    assert variant == "package_record" and said.startswith("/var/log/dpkg.log: none")


def test_the_missing_lines_are_put_back():
    def put_back(events, earlier, complete=True):
        lines, unread = assess._put_back(context(events, earlier, read_whole=complete))
        return lines, unread.get("dpkg", [])

    assert put_back([OLD, FIX], [(10, [OLD, FIX])]) == ([], [])
    assert put_back([OLD, LATE], [(10, [OLD, FIX])]) == ([FIX], [])
    # Emptied: nothing says what happened between the last check before and its new start.
    lines, unread = put_back([LATE], [(10, [OLD, FIX])])
    assert lines == [OLD, FIX] and unread == [(ago(10), ago(3))]
    lines, unread = put_back([], [(10, [OLD, FIX])])
    assert lines == [OLD, FIX] and unread[0][0] == ago(10)
    assert put_back([FIX, LATE], [(10, [OLD, FIX])]) == ([OLD], [])  # rotated: nothing unread
    # An earlier check that didn't read it whole vouches for none of the time.
    assert put_back([LATE], [(10, [OLD, FIX])], complete=False)[1] == [(ago(200), ago(3))]
    # Three checks: one that no longer is the baseline or the previous one.
    lines, _ = put_back([OLD, LATE], [(30, [OLD]), (10, [OLD, FIX]), (2, [OLD, LATE])])
    assert lines == [FIX]


def test_times_that_can_t_be_read():
    odd = Event(None, None, "software:x", "package.install", {"manager": "dpkg", "name": "x"})
    far = Event("30000-01-01", None, "software:x", "package.install", {})
    assert package_log.lost([odd, far], [[odd, far, FIX]])["dpkg"].early == [FIX]
    assert package_log.unread({}, [], []) == {}
    made_up = [Event(f"{year}-01-01T00:00:00", None, "software:x", "package.install", {"name": "x"})
               for year in ("0001", "9999")]  # fmt: skip
    assert package_log.lost([OLD, *made_up], [[OLD, *made_up]]) == {}


def variants(events, earlier, **more):
    return [f[0] for f in found(events, earlier, **more)]


def test_a_line_rewritten_in_place():
    before = [(10, [OLD, FIX])]
    for forged in (
        line(20, "openssl", "3.1", previous="3.1"),  # as if it was fixed already
        line(20, "openssl", "3.1", kind="install", previous=None),  # as if it was never there
        line(20, "openssl", "3.1", kind="downgrade"),
    ):
        assert variants([OLD, forged], before) == ["package_lines"]
    removed = line(20, "php", None, "remove", previous="8")
    purged = line(20 - 1 / 24, "php", None, "purge", previous="8")
    assert variants([OLD, purged], [(10, [OLD, removed, purged])]) == ["package_lines"]
    # Before 0.3.14 an rpm update came without the version it replaced.
    short = line(20, "openssl", "3.1", manager="rpm", previous=None)
    full, old = line(20, "openssl", "3.1", manager="rpm"), line(200, "bash", manager="rpm")
    assert variants([old, full], [(10, [old, short])]) == []
    assert variants([old, short], [(10, [old, full])]) == ["package_lines"]


def test_one_line_stands_for_one():
    """Fixed, put back, and fixed again, in a day."""
    again = [line(20 - n / 10, "openssl", v) for n, v in enumerate(("3.1", "3.0", "3.1"))]
    assert variants([OLD, *again[:2]], [(10, [OLD, *again])]) == ["package_lines"]
    assert variants([OLD, *again], [(10, [OLD, *again])]) == []
    # A log copied while it was rotated has a line twice: that is one.
    assert variants([OLD, FIX], [(10, [OLD, FIX, FIX])]) == []
    # dpkg's whole log an hour off: the server's time zone changed.
    zone = [line(20 - n / 10 - 1 / 24, "openssl", v) for n, v in enumerate(("3.1", "3.0", "3.1"))]
    assert variants([line(200 - 1 / 24, "bash"), *zone], [(10, [OLD, *again])]) == []


def test_a_clock_set_right_since():
    """What each check corrects the times by says nothing of whether a line is the same."""
    off = [replace(e, corrected=(ago(d) - timedelta(days=3)).isoformat())
           for e, d in ((OLD, 200), (FIX, 20))]  # fmt: skip
    made = context([OLD, FIX], [(10, off)])
    assert run_checks(made)[0] is not None and assess._put_back(made) == ([], {})
    assert variants([OLD, FIX], [(10, off)]) == []


def test_a_server_made_anew_under_the_same_name():
    """Its baseline was replaced: the machine before it says nothing of this one."""
    new = [line(5, "base-files"), line(4, "openssl", "3.1")]
    made = context(new, [(30, [OLD, FIX]), (3, new)])
    made.baseline_time = ago(3).isoformat()
    assert assess._put_back(made) == ([], {})
    # The same machine, its changes accepted: what an earlier check read still counts.
    made = context([OLD, LATE], [(10, [OLD, FIX]), (2, [OLD, LATE])])
    made.baseline_time = ago(2).isoformat()
    assert assess._put_back(made)[0] == [FIX]


def test_rotation_leaves_no_time_unread():
    """A baseline older than what the log keeps: the checks between read all of it."""

    def log(at):
        return [line(n, "zz", str(n)) for n in range(at + 35, at, -1)]

    weekly = [(at, log(at)) for at in range(80, 1, -7)]
    lines, unread = assess._put_back(context(log(0), weekly))
    assert len(lines) == 80 - 0 and unread == {}
    # A month without a check is one.
    some = [w for w in weekly if not 10 < w[0] < 70]
    [(began, ended)] = assess._put_back(context(log(0), some))[1]["dpkg"]
    assert began == ago(73) and ago(50) < ended < ago(30)


def test_a_check_that_read_the_history_in_part_covers_no_time():
    """Two that did, and one between them that didn't."""
    steps = [(60, [line(90, "a"), line(61, "b")]), (30, [line(61, "b"), line(31, "c")])]
    now = [line(31, "c"), LATE]
    for whole_one, expected in ((True, {}), (False, {"dpkg": [(ago(60), ago(31))]})):
        made = context(now, steps)
        checks = made.earlier_checks()
        checks[1].whole = lambda whole_one=whole_one: whole_one
        made.earlier_checks = lambda checks=checks: checks
        assert assess._put_back(made)[1] == expected


def test_what_the_baseline_accepted_isn_t_reported():
    made = context([OLD, LATE], [(10, [OLD, FIX]), (2, [OLD, LATE])])
    made.baseline_time = ago(2).isoformat()
    assert of(run_checks(made)[0], "logs.cleared") == []


def test_another_manager_s_lines_cover_nothing():
    planted = line(300, "x", manager="pacman")
    holes = assess._put_back(context([planted, LATE], [(10, [OLD, FIX])]))[1]
    assert holes == {"dpkg": [(ago(10), ago(3))]}


def test_new_goes_by_the_last_check_that_read_it_whole():
    made = context([OLD, LATE], [(10, [OLD, FIX]), (1, [OLD, LATE])])
    checks = made.earlier_checks()
    checks[1].whole = lambda: False
    made.earlier_checks = lambda: checks
    [one] = of(run_checks(made)[0], "logs.cleared")
    assert one.new is True


def test_many_lines_take_little_time():
    """Of one package and version, each a day and more from the next: a made-up log."""
    import time

    lines = [line(n * 1.2, "x") for n in range(12000)]
    lines = [e for e in lines if e.time > "1990"]
    started = time.monotonic()
    package_log.lost([], [lines] * 3)
    assert time.monotonic() - started < 10


def test_all_that_one_log_file_had():
    """`truncate -s 0 /var/log/*.log` leaves the rotated copies."""

    def at(event, name):
        return replace(event, source=f"software:/var/log/{name}")

    old, fix, late = at(OLD, "dpkg.log.1"), at(FIX, "dpkg.log"), at(LATE, "dpkg.log")
    more = at(line(15, "tar"), "dpkg.log")
    [(variant, band, new, said)] = found([old], [(2, [old, fix, late])])
    assert (variant, band, new) == ("package_record", "medium", True)
    assert said == (
        "/var/log/dpkg.log: none of the 2 change(s) an earlier check read in this file is there"
        " now, though older ones are, the newest: upgrade curl 8 (2026-12-29)"
    )
    assert assess._put_back(context([old], [(2, [old, fix, late])]))[0] == [fix, late]
    # One line from a file that has others is the worse one, also if it was alone there once.
    for earlier in ([(2, [old, fix, more])], [(18, [old, fix]), (2, [old, fix, more])]):
        assert found([old, more], earlier)[0][:2] == ("package_lines", "high")
    # Emptied after it was rotated: the check before has the file under its old name.
    renamed = [at(FIX, "dpkg.log.1"), at(OLD, "dpkg.log.2.gz"), late]
    assert found([old, fix], [(10, [old, fix]), (2, renamed)])[0][:2] == (
        "package_record",
        "medium",
    )
