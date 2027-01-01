"""Each host's analysis in a process of its own, stopped past its time
(checker.analysis_limit; plans/analysis-time-limit-plan-2026-12-06.md).

These run the real child process: the conftest's patches don't reach it, so no
analysis here has anything for the PAM check to download. A slow analysis is
the real child with checker.assess.analyze replaced by one that waits."""

import os
import pickle
import subprocess
import sys
import time
from pathlib import Path

import pytest
from test_snapshot import add_bundle, host_records

from checker import __version__, analysis_limit, cli, report
from checker.analysis_limit import AnalysisFailed, AnalysisStopped, Verifying, minutes_for
from checker.assess import load_assessment
from checker.baseline import changes, usable_bundles
from checker.evidence import ANALYSIS_STOPPED, EvidenceError
from checker.fleet import fleet_host
from checker.settings import change as change_setting
from checker.verify.fetch import RunClock
from checker.web import wording

ROOTED = host_records(accounts=(("root", 0), ("jch", 1000), ("toor", 0)))

# The child, with an analysis that says it used 5 seconds of downloads, marks
# that it started, and waits.
SLOW_CHILD = """
import pathlib, time
import checker.analysis_limit as limit
import checker.assess as assess

def slow(*args, verifier=None, **kwargs):
    if verifier is not None:
        verifier.used += 5.0
    pathlib.Path(__file__).with_name("started").write_text("started")
    time.sleep(120)

limit._verifier = lambda verifying, run: run
assess.analyze = slow
limit.child_main()
"""


@pytest.fixture(autouse=True)
def _in_a_process_of_its_own(monkeypatch):
    monkeypatch.setattr(analysis_limit, "IN_PROCESS", False)


@pytest.fixture(autouse=True)
def children(monkeypatch):
    """Every child started."""
    started = []
    real = analysis_limit._start

    def start():
        started.append(real())
        return started[-1]

    monkeypatch.setattr(analysis_limit, "_start", start)
    return started


def _no_children(children=()):
    return all(child.poll() is not None for child in children)


# The child, with reading some bundles slow (SLEEPS: id to seconds).
SLOW_READING = """
import pathlib, time
import checker.analysis as analysis
import checker.analysis_limit as limit

real = analysis._parse_bundle

def slow(row, identity):
    if row["id"] in SLEEPS:
        pathlib.Path(__file__).with_name("started").write_text(row["id"])
        time.sleep(SLEEPS[row["id"]])
    return real(row, identity)

analysis._parse_bundle = slow
limit.child_main()
"""


@pytest.fixture
def slow(tmp_path, monkeypatch):
    """Makes the next children slow; returns where each marks that it started."""
    folder = tmp_path / "slow"
    folder.mkdir()
    (folder / "slow_child.py").write_text(SLOW_CHILD)
    program = f"import sys; sys.path.insert(0, {str(folder)!r}); " + (
        analysis_limit.CHILD_PROGRAM.replace(
            "from checker.analysis_limit import child_main; child_main()", "import slow_child"
        )
    )
    original = analysis_limit.CHILD_PROGRAM

    class Slow:
        started = folder / "started"
        program = ""

        @staticmethod
        def on():
            monkeypatch.setattr(analysis_limit, "CHILD_PROGRAM", program)
            Slow.program = program

        @staticmethod
        def off():
            monkeypatch.setattr(analysis_limit, "CHILD_PROGRAM", original)

        @staticmethod
        def reading(sleeps):
            (folder / "slow_child.py").write_text(f"SLEEPS = {sleeps!r}\n" + SLOW_READING)
            Slow.on()

    return Slow


def test_the_child_analyses_and_stores_the_assessment(home, children):
    base, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    off = config.verify.model_copy(update={"enabled": False})
    found = analysis_limit.analyze(
        store, "web01", identity, config.recipients, verifying=Verifying(off, base)
    )
    assert found["bundle_id"] == "b1"
    assert load_assessment(store, "b1", identity) == found
    assert children and _no_children(children)


def test_an_analysis_past_its_time_is_stopped(home, children):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    with pytest.raises(AnalysisStopped, match=r"stopped after 0\.01 seconds"):
        analysis_limit.analyze(store, "web01", identity, config.recipients, seconds=0.01)
    assert _no_children(children)
    assert load_assessment(store, "b1", identity) is None  # killed before it stored one


def test_the_limit_comes_from_the_settings(home):
    base, store, _, _ = home
    assert minutes_for(store) == 15
    change_setting(base, "analysis.minutes_per_host", "7")
    assert minutes_for(store) == 7


def test_the_analysis_s_own_error_comes_back_as_it_was(home):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    with pytest.raises(EvidenceError) as raised:
        analysis_limit.analyze(store, "web01", identity, config.recipients, "nope")
    assert type(raised.value) is EvidenceError
    assert "nope" in str(raised.value)


def test_any_other_failure_is_named(home, children):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    with pytest.raises(AnalysisFailed, match="the analysis failed: AttributeError"):
        analysis_limit.analyze(
            store, "web01", identity, config.recipients, packs=["not a pack"], pack_problems=[]
        )
    assert _no_children(children)


def test_the_run_s_download_clock_goes_to_the_child_and_back(home):
    base, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    clock = RunClock(600)
    clock.used = 100.0
    analysis_limit.analyze(
        store, "web01", identity, config.recipients,
        verifying=Verifying(config.verify, base, cached_only=True, run=clock),
    )  # fmt: skip
    assert clock.used == 100.0  # nothing downloaded, nothing more used


def test_checker_analyze_says_when_a_host_was_stopped(home, monkeypatch, capsys, children):
    add_bundle(home, "b1", 0, host_records())
    monkeypatch.setattr(analysis_limit, "minutes_for", lambda store: 0.0002)  # 12 ms
    assert cli.main(["analyze", "web01"]) == 1
    err = capsys.readouterr().err
    assert "checker: web01: the analysis was stopped after 0.0002 minutes" in err
    assert _no_children(children)


def test_a_stop_part_way_is_kept_and_later_analyses_leave_that_bundle_out(home, slow, children):
    base, store, identity, config = home
    add_bundle(home, "b0", 0, host_records())
    add_bundle(home, "b1", 10, host_records())
    add_bundle(home, "b2", 20, host_records())
    clock = RunClock(600)
    slow.on()
    with pytest.raises(AnalysisStopped) as stopped:
        analysis_limit.analyze(
            store, "web01", identity, config.recipients, "b1",
            verifying=Verifying(None, base, run=clock), seconds=3,
        )  # fmt: skip
    assert slow.started.exists()  # stopped part-way, not at its start
    assert _no_children(children)
    assert stopped.value.limit == "3 seconds" and not stopped.value.run_out
    assert "Someone in control of the server" in str(stopped.value)
    assert clock.used == 5.0  # its downloads count, though it never answered
    assert load_assessment(store, "b1", identity) is None
    assert store.stopped("web01")["b1"]["limit"] == "3 seconds"
    assert [r["id"] for r in usable_bundles(store, "web01")] == ["b0", "b2"]
    slow.off()
    found = analysis_limit.analyze(store, "web01", identity, config.recipients, "b2")
    assert any(
        note.startswith("the collection from ") and "left out because its analysis was stopped"
        in note for note in found["notes"]
    )  # fmt: skip
    # An analysis of the stopped bundle that finishes makes it usable again.
    analysis_limit.analyze(store, "web01", identity, config.recipients, "b1")
    assert store.stopped("web01") == {}


def test_a_stop_because_the_run_s_time_ran_out_isn_t_kept(home, slow, children):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    slow.on()
    with pytest.raises(AnalysisStopped, match="the run's time ran out") as stopped:
        analysis_limit.analyze(
            store, "web01", identity, config.recipients, seconds=60, until=time.monotonic() + 2
        )
    assert stopped.value.run_out
    assert store.stopped("web01") == {}
    assert _no_children(children)


def test_the_child_ends_when_its_parent_does(home, slow, tmp_path):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    slow.on()
    job = analysis_limit._Job(
        store=store.opened_with, host="web01", identity=str(identity),
        recipients=config.recipients, bundle_id="b1", prior=(0.01, "default"), whitelist=None,
        packs=None, pack_problems=None, verify=None, home=None, cached_only=False,
        run_seconds=None, run_used=0.0,
    )  # fmt: skip
    payload = pickle.dumps((__version__, pickle.dumps(job)))
    framed = tmp_path / "job"
    framed.write_bytes(analysis_limit._LENGTH.pack(len(payload)) + payload)
    parent_program = (
        "import subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-I', '-c', sys.argv[1], sys.argv[2]],"
        " stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)\n"
        "child.stdin.write(open(sys.argv[3], 'rb').read()); child.stdin.flush()\n"
        "print(child.pid, flush=True)\n"
        "time.sleep(120)\n"
    )
    package = os.path.dirname(os.path.dirname(os.path.abspath(analysis_limit.__file__)))
    parent = subprocess.Popen(
        [sys.executable, "-I", "-c", parent_program, slow.program, package, str(framed)],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        pid = int(parent.stdout.readline())
        deadline = time.monotonic() + 30
        while not slow.started.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert slow.started.exists()
    finally:
        parent.kill()  # as kill -9 would: nothing of the parent's runs after it
        parent.wait()
        parent.stdout.close()

    def ended() -> bool:
        try:
            status = Path(f"/proc/{pid}/status").read_text()
        except FileNotFoundError:
            return True
        return "\nState:\tZ" in status

    deadline = time.monotonic() + 10
    while not ended() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert ended()


def test_nothing_from_the_folder_or_the_environment_is_imported_into_the_child(
    home, tmp_path, monkeypatch
):
    base, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    planted = tmp_path / "planted"
    planted.mkdir()
    marker = tmp_path / "imported"
    for name in ("json", "socket", "yaml", "pickle"):
        (planted / f"{name}.py").write_text(f"open({str(marker)!r}, 'a').write('{name}')\n")
    monkeypatch.chdir(planted)
    monkeypatch.setenv("PYTHONPATH", str(planted))
    found = analysis_limit.analyze(store, "web01", identity, config.recipients)
    assert found["bundle_id"] == "b1"
    assert not marker.exists()


def test_a_job_from_another_version_isn_t_run(home, monkeypatch):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    monkeypatch.setattr(analysis_limit, "__version__", "0.0.0-another")
    with pytest.raises(AnalysisFailed, match="updated during this run"):
        analysis_limit.analyze(store, "web01", identity, config.recipients)


# --- A stopped collection, afterwards (D3, D5) ------------------------------------------


def test_an_automatic_baseline_whose_analysis_was_stopped_is_chosen_again(home):
    _, store, identity, config = home
    add_bundle(home, "b0", 0, host_records())
    add_bundle(home, "b1", 10, host_records())
    analysis_limit.analyze(store, "web01", identity, config.recipients, "b0")
    store.custody("b0", ANALYSIS_STOPPED, {"limit": "15 minutes"})  # re-analysed, and stopped
    found = changes(store, "web01", identity, config.recipients, "b1")
    assert found.baseline_id == "b1"
    assert any("first baseline" in note and "was left out" in note for note in found.notes)


def test_only_stopped_collections_say_so(home):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    store.custody("b1", ANALYSIS_STOPPED, {"limit": "15 minutes"})
    with pytest.raises(EvidenceError, match="every usable collection of web01 had its analysis"):
        analysis_limit.analyze(store, "web01", identity, config.recipients)


def test_the_fleet_and_the_report_show_a_stopped_analysis_in_place_of_the_band(home):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, ROOTED)
    analysis_limit.analyze(store, "web01", identity, config.recipients, "b1")
    add_bundle(home, "b2", 10, host_records())
    store.custody("b2", ANALYSIS_STOPPED, {"limit": "15 minutes"})
    item = fleet_host(store, "web01", identity)
    assert item.state == "analysis_stopped" and item.band is None
    assert item.stopped_after == "15 minutes" and item.last_readable_band == "High"
    assert item.collected_at == store.bundle("b2")["started_at"]
    shown = wording.row(item)
    assert shown.verdict == "Its analysis was stopped"
    assert "Check this server" in shown.action
    assert shown.notes[0] == "The analysis of its latest collection was stopped after 15 minutes."
    told = report.host_report(store, "web01", identity, config.recipients)
    assert told.row["id"] == "b1"
    assert told.assessment["notes"][0].startswith("The collection from ")
    assert "stopped after 15 minutes" in told.assessment["notes"][0]
    # Once an analysis of it finishes, it is the host's result again.
    analysis_limit.analyze(store, "web01", identity, config.recipients, "b2")
    assert fleet_host(store, "web01", identity).state == "analysed"


def test_a_report_on_several_hosts_leaves_out_one_whose_analysis_is_stopped(
    home, tmp_path, monkeypatch
):
    _, store, identity, config = home
    add_bundle(home, "a1", 0, host_records())
    add_bundle(home, "w1", 0, host_records(), host="web02")
    analysis_limit.analyze(store, "web01", identity, config.recipients, "a1")
    real = report.analyze

    def limited(store, host, *args, **kwargs):
        if host == "web02":
            raise AnalysisStopped("the analysis was stopped after 15 minutes", "15 minutes")
        return real(store, host, *args, **kwargs)

    monkeypatch.setattr(report, "analyze", limited)
    left_out: list[str] = []
    path = report.write_report(
        store, ["web01", "web02"], identity, config.recipients, tmp_path / "reports",
        left_out=left_out,
    )  # fmt: skip
    assert path.name.startswith("report-web01-")
    assert left_out == ["web02: the analysis was stopped after 15 minutes"]
    with pytest.raises(AnalysisStopped, match="^web02: the analysis was stopped"):
        report.write_report(store, ["web02"], identity, config.recipients, tmp_path / "reports")


def test_a_stop_while_reading_an_earlier_bundle_is_kept_with_that_one_too(home, slow, children):
    """After a parser change, say, an analysis reads its previous bundle again: if that
    is what never ends, it is left out too, and the next analysis goes ahead.

    It is to blame if reading it took half the limit or more. So starting the child can take
    6 of the 12 seconds. With a limit of 3, a busy runner took more than half of it."""
    _, store, identity, config = home
    add_bundle(home, "b0", 0, host_records())
    add_bundle(home, "b1", 10, host_records())  # never analysed: read again by b2's
    add_bundle(home, "b2", 20, host_records())
    add_bundle(home, "b3", 30, host_records())
    analysis_limit.analyze(store, "web01", identity, config.recipients, "b0")
    slow.reading({"b1": 120})
    with pytest.raises(AnalysisStopped):
        analysis_limit.analyze(store, "web01", identity, config.recipients, "b2", seconds=12)
    assert slow.started.exists()
    stopped = store.stopped("web01")
    assert set(stopped) == {"b1", "b2"}
    assert stopped["b1"]["reading it for"] == "b2"
    found = analysis_limit.analyze(store, "web01", identity, config.recipients, "b3")
    assert found["bundle_id"] == "b3"  # the same slow child, which no longer meets b1
    assert _no_children(children)


def test_checker_report_all_names_a_host_with_only_stopped_collections(home, capsys):
    _, store, identity, config = home
    add_bundle(home, "a1", 0, host_records())
    add_bundle(home, "w1", 0, host_records(), host="web02")
    analysis_limit.analyze(store, "web01", identity, config.recipients, "a1")
    store.custody("w1", ANALYSIS_STOPPED, {"limit": "15 minutes"})
    assert cli.main(["report", "--all"]) == 0
    err = capsys.readouterr().err
    assert "left out of the report: every usable collection of web02 had its analysis" in err
    assert cli.main(["analyze", "--all"]) == 1
    assert "checker: web02: every usable collection of web02" in capsys.readouterr().err


def test_checker_analyze_says_which_newer_collections_were_stopped(home, capsys):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    add_bundle(home, "b2", 10, host_records())
    store.custody("b2", ANALYSIS_STOPPED, {"limit": "15 minutes"})
    cli.main(["analyze", "web01"])
    err = capsys.readouterr().err
    assert "checker: web01: The collection from " in err
    assert "wasn't analysed: its analysis was stopped after 15 minutes" in err


def test_an_honest_earlier_bundle_isn_t_blamed_for_time_another_used(home, slow, children):
    """The bundle analysed takes most of the time, and the kill lands while an
    earlier one is read: only the one analysed is kept as stopped.

    Of the 12 seconds, b2 takes 7. Starting the child gets the other 5 (with only 1,
    the kill sometimes landed in b2's own reading on a busy runner), and b1 is read
    for less than half the limit whatever the start took, so it's never to blame."""
    _, store, identity, config = home
    add_bundle(home, "b0", 0, host_records())
    add_bundle(home, "b1", 10, host_records())  # never analysed: read after b2's own reading
    add_bundle(home, "b2", 20, host_records())
    analysis_limit.analyze(store, "web01", identity, config.recipients, "b0")
    slow.reading({"b2": 7, "b1": 120})
    with pytest.raises(AnalysisStopped):
        analysis_limit.analyze(store, "web01", identity, config.recipients, "b2", seconds=12)
    assert slow.started.read_text() == "b1"  # stopped while reading b1
    assert set(store.stopped("web01")) == {"b2"}
    assert _no_children(children)
