"""Each host's analysis in a process of its own, stopped past its time
(checker.analysis_limit; plans/analysis-time-limit-plan-2026-12-06.md).

These run the real child process: the conftest's patches don't reach it, so no
analysis here has anything for the PAM check to download."""

import multiprocessing

import pytest
from test_snapshot import add_bundle, host_records

from checker import analysis_limit, cli
from checker.analysis_limit import AnalysisFailed, AnalysisStopped, Verifying, minutes_for
from checker.assess import load_assessment
from checker.evidence import EvidenceError
from checker.settings import change as change_setting
from checker.verify.fetch import RunClock


@pytest.fixture(autouse=True)
def _in_a_process_of_its_own(monkeypatch):
    monkeypatch.setattr(analysis_limit, "IN_PROCESS", False)


def _no_children():
    return not [c for c in multiprocessing.active_children() if c.name == "checker-analysis"]


def test_the_child_analyses_and_stores_the_assessment(home):
    base, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    off = config.verify.model_copy(update={"enabled": False})
    found = analysis_limit.analyze(
        store, "web01", identity, config.recipients, verifying=Verifying(off, base)
    )
    assert found["bundle_id"] == "b1"
    assert load_assessment(store, "b1", identity) == found
    assert _no_children()


def test_an_analysis_past_its_time_is_stopped(home):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    with pytest.raises(AnalysisStopped, match=r"stopped after 0\.01 seconds"):
        analysis_limit.analyze(store, "web01", identity, config.recipients, seconds=0.01)
    assert _no_children()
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


def test_any_other_failure_is_named(home):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    with pytest.raises(AnalysisFailed, match="the analysis failed: AttributeError"):
        analysis_limit.analyze(
            store, "web01", identity, config.recipients, packs=["not a pack"], pack_problems=[]
        )
    assert _no_children()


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


def test_checker_analyze_says_when_a_host_was_stopped(home, monkeypatch, capsys):
    add_bundle(home, "b1", 0, host_records())
    monkeypatch.setattr(analysis_limit, "minutes_for", lambda store: 0.0002)  # 12 ms
    assert cli.main(["analyze", "web01"]) == 1
    err = capsys.readouterr().err
    assert "checker: web01: the analysis was stopped after 0.0002 minutes" in err
    assert _no_children()
