"""The calibration harness's judging and table (no servers)."""

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "integration"))
import calibrate  # noqa: E402


def test_done_means_2_and_3_are_judged():
    clean = [
        {
            "distro": "rocky9",
            "probability": 0.084,
            "band": "Low",
            "passed": True,
            "findings_by_band": {"low": 3},
            "official": {"unchanged": {"matched": 47}},
        },
        {
            "distro": "ubuntu24.04",
            "probability": 0.14,
            "band": "Elevated",
            "passed": True,
            "findings_by_band": {"medium": 1},
            "official": {
                "unchanged": {"matched": 40, "not_checked": 7},
                "unchanged_not_checked": {"out of reach": 7},
            },
        },
    ]
    detection = [
        {
            "distro": "rocky9",
            "probability": 1.0,
            "band": "Critical",
            "found": ["a", "b"],
            "missing": [],
        },
        {
            "distro": "ubuntu24.04",
            "probability": 1.0,
            "band": "Critical",
            "found": ["a"],
            "missing": ["chain web-shell-used: not found"],
        },
    ]
    text, problems = calibrate.table(clean, detection)
    assert "| rocky9 | 8.4% | Low | 3 low |" in text
    assert "| ubuntu24.04 | 100.0% | Critical | 1 found, 1 missed |" in text
    assert problems == [
        "ubuntu24.04 (clean) scored Elevated (14.0%)",
        "ubuntu24.04: login files not compared with the signed packages: 7 (out of reach)",
        "ubuntu24.04: chain web-shell-used: not found",
    ]
    _, problems = calibrate.table([], [{"distro": "x", "probability": 0.3, "band": "Elevated"}])
    assert problems == ["x (compromised) scored Elevated (30.0%)"]
    [problem] = calibrate.table([{"distro": "x", "band": "Low", "passed": True}], [])[1]
    assert problem == "x: no login file was compared with the signed packages"


def test_the_table_goes_between_its_markers(tmp_path, monkeypatch):
    doc = tmp_path / "scoring.md"
    doc.write_text("# Scoring\n\nintro\n")
    monkeypatch.setattr(calibrate, "SCORING", doc)
    calibrate.write_docs("first")
    calibrate.write_docs("second")
    text = doc.read_text()
    assert text.count(calibrate.START) == 1 and "second" in text and "first" not in text


def test_the_deploy_day_gets_its_own_table_and_is_judged():
    def outcome(band, probability, counts, problems=(), used=()):
        return {"band": band, "probability": probability, "findings_by_band": counts,
                "problems": list(problems), "rules_used": list(used)}  # fmt: skip

    deploy = [
        {"distro": "rocky9", "passed": True,
         "without_notice": outcome("High", 0.9, {"medium": 4, "low": 2}),
         "with_notice": outcome("Low", 0.05, {"low": 2}, used=["a", "b", "c", "d", "e"]),
         "after_baseline": outcome("Low", 0.03, {})},
        {"distro": "ubuntu24.04", "passed": False,
         "without_notice": outcome("High", 0.9, {"medium": 4}),
         "with_notice": outcome("Elevated", 0.2, {"medium": 1},
                                ["with notice it reads Elevated (0.2)"]),
         "after_baseline": None},
    ]  # fmt: skip
    text, problems = calibrate.table([], [], deploy)
    assert (
        "| rocky9 | High (90.0%); left: 4 medium, 2 low | Low (5.0%); left: 2 low"
        " | Low (3.0%); left: none | 5 |" in text
    )
    assert (
        "| ubuntu24.04 | High (90.0%); left: 4 medium | Elevated (20.0%); left: 1 medium"
        " | ? (?); left: none | 0 |" in text
    )
    assert problems == [
        "ubuntu24.04: the deploy-day proof failed",
        "ubuntu24.04 (deploy, with notice): with notice it reads Elevated (0.2)",
    ]
    inconclusive = [{"distro": "rocky9", "inconclusive": "only 3 packages patched"}]
    assert calibrate.table([], [], inconclusive)[1] == [
        "rocky9 (deploy): inconclusive, only 3 packages patched"]  # fmt: skip


def test_a_deploy_errors_and_golden_failures_are_named_once():
    broken = [{"distro": "rocky9", "passed": False, "error": "the server never came up",
               "without_notice": None, "with_notice": None, "after_baseline": None,
               "golden_error": "an address survived"}]  # fmt: skip
    text, problems = calibrate.table([], [], broken)
    assert "| rocky9 | ? (?); left: none | ? (?); left: none | ? (?); left: none | ? |" in text
    assert problems == ["rocky9 (deploy): the server never came up"]
    _, problems = calibrate.table([], [], broken, golden=True)
    assert problems[-1] == "rocky9 (deploy): its golden case: an address survived"


def test_a_login_file_that_could_not_be_fetched_is_said():
    read = {"unchanged": {"matched": 51}, "not_checked": {}, "unchanged_not_checked": {}}
    assert calibrate.unchecked({**read, "transient": 0, "offline": 0, "starved": 0}) == ""
    assert "1 (no time left)" in calibrate.unchecked({**read, "starved": 1})


SLOW_TO_CLEAN_UP = """
import signal, sys, time
signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))  # as the proofs take it
print("created", flush=True)
try:
    time.sleep(60)
finally:
    time.sleep(1.5)  # deleting servers
    open(sys.argv[2] + ".deleted", "w").close()
    print("deleted", flush=True)
"""


@pytest.mark.parametrize("how", ["ctrl-c", "killed"])
def test_a_stopped_run_waits_for_every_proof_to_delete_its_servers(tmp_path, how):
    for name in ("one_proof.py", "two_proof.py"):
        (tmp_path / name).write_text(SLOW_TO_CLEAN_UP)
    here = str(Path(calibrate.__file__).parent)
    code = (
        f"import sys; sys.path.insert(0, {here!r}); import calibrate; from pathlib import Path;"
        f" calibrate.HERE = w = Path({str(tmp_path)!r});"
        " import signal; signal.signal(signal.SIGTERM, calibrate.stop);"
        # Started in the background, as a test run can be, a shell has Ctrl-C ignored.
        " signal.signal(signal.SIGINT, signal.default_int_handler);"
        " calibrate.proved(('one_proof.py', w / 'a'), ('two_proof.py', w / 'b'))"
    )
    # A session of its own: Ctrl-C reaches every program in it, as in a terminal.
    running = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", code],
        env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        start_new_session=True,
    )
    try:
        assert {running.stdout.readline(), running.stdout.readline()} == {
            "one: created\n",
            "two: created\n",
        }
        time.sleep(0.3)
        if how == "ctrl-c":
            os.killpg(running.pid, signal.SIGINT)
        else:
            running.terminate()
        said = running.communicate(timeout=20)[0]
    finally:
        running.kill()
    assert running.returncode != 0
    assert said.count("deleted") == 2
    assert (tmp_path / "a.deleted").exists() and (tmp_path / "b.deleted").exists()


def test_a_second_try_is_kept_to_be_said_again(tmp_path, monkeypatch, capsys):
    said = f"arch: {calibrate.proof.SECOND_TRY}, since the first broke off: lost"
    (tmp_path / "one_proof.py").write_text(f"print({said!r}); print('arch: deleted x')")
    monkeypatch.setattr(calibrate, "HERE", tmp_path)
    monkeypatch.setattr(calibrate, "BROKE_OFF", [])
    calibrate.run("one_proof.py", tmp_path / "out.json")
    assert calibrate.BROKE_OFF == [f"one: {said}"]
