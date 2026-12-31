"""The old-baseline proof's judging, and reading the lists its images are checked by. No servers."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "integration"))
import local_vm  # noqa: E402
import old_baseline_proof as proof  # noqa: E402


def _finding(title="A new file", band="medium", entities=(), check="persistence.files", **more):
    return {
        "check": check,
        "variant": None,
        "title": title,
        "band": band,
        "ratio": {"low": 1.5, "medium": 4.0, "high": 20.0}[band],
        "entities": list(entities),
        "entities_complete": True,
        "summary": "",
        **more,
    }


def test_a_finding_the_older_release_lacks_or_gives_less_weight_is_new():
    old = [_finding(entities=["path:/etc/a", "pid:10"]), _finding("A reboot", "low", ["boot:1"])]
    same = [_finding(entities=["pid:99", "path:/etc/a"]), _finding("A reboot", "low", ["boot:2"])]
    assert proof.unmatched(same, old) == []
    for more in (
        _finding("An sshd setting was added", entities=["path:/run/tmpfiles.d/static-nodes.conf"]),
        _finding(entities=["path:/etc/b"]),
        _finding(band="high", entities=["path:/etc/a"]),
        _finding(ratio=8.0, entities=["path:/etc/a"]),
        _finding(check="sshd.config", entities=["path:/etc/a"]),
        _finding(variant="other", entities=["path:/etc/a"]),
    ):
        assert proof.unmatched([same[1], more], old) == [more]
    assert proof.unmatched([_finding(band="low", entities=["path:/etc/a"])], old) == []


def test_findings_of_the_same_thing_are_counted():
    one = _finding("A hidden process", entities=["pid:1"])
    two = _finding("A hidden process", entities=["pid:2"])
    assert len(proof.unmatched([one, two], [two])) == 1
    assert len(proof.unmatched([one, two, one], [two])) == 2
    # Each is matched with one of its weight, whatever their order.
    high = _finding("A hidden process", "high", ["pid:3"])
    assert proof.unmatched([one, high], [high, two]) == []
    assert proof.unmatched([one, high], [two, one]) == [high]
    # A group listed in part says how many in its summary.
    some = _finding(entities_complete=False, summary="25 files")
    more = _finding(entities_complete=False, summary="500 files")
    assert proof.unmatched([more], [some]) == [more]


def _report(**changes):
    return {
        "findings": [_finding()],
        "score": {"band": "Low", "probability": 0.07, "log_odds": -2.6, "chains": []},
        "checks_not_run": [],
        "bundle": {"status": "complete"},
        "baseline_id": "one",
        "notes": [],
        **changes,
    }


def test_what_an_update_would_tell_of_an_unchanged_server():
    fleet = "vm  Low 7.0%  collected 2026-12-31\n  can't be relied on: no system journal events\n"
    assert proof.told(_report(), _report(), fleet, fleet, "0.3.0") == []
    elevated = {"band": "Elevated", "probability": 0.37, "log_odds": -0.5}
    elevated["chains"] = [{"title": "a, then b", "findings": [1]}]
    for changes, said in (
        ({"findings": [_finding(), _finding("Another")]}, "Another"),
        ({"checks_not_run": ["sshd.config"]}, "didn't run"),
        ({"bundle": {"status": "partial"}}, "partial"),
        ({"baseline_id": None}, "baseline"),
        ({"baseline_id": "two"}, "baseline"),
        ({"notes": ["the baseline is from before"]}, "a note: the baseline"),
    ):
        (line,) = proof.told(_report(**changes), _report(), fleet, fleet, "0.3.0")
        assert said in line
    lines = proof.told(_report(score=elevated), _report(), fleet, fleet, "0.3.0")
    assert ["estimate" in lines[0], "chain" in lines[1], "fleet page" in lines[2]] == [True] * 3
    # The label goes by the band, so it isn't what's new; another doubt is.
    serious = fleet.replace("can't be relied on", "may have changed since")
    assert proof.told(_report(), _report(), serious, fleet, "0.3.0") == []
    less = fleet + "  can't be relied on: it can see less than before: 8 files\n"
    (line,) = proof.told(_report(), _report(), less, fleet, "0.3.0")
    assert "less than before" in line
    other = fleet + "  out of date: its settings\n"
    (line,) = proof.told(_report(), _report(), other, fleet, "0.3.0")
    assert "out of date" in line
    # What changed since the analysis before, and a count of gaps, aren't what's looked for.
    history = fleet + "  was Elevated at the analysis before\n  coverage gaps: 9\n"
    assert proof.told(_report(), _report(), history, fleet, "0.3.0") == []
    (line,) = proof.told(_report(), _report(), "", fleet, "0.3.0")
    assert "doesn't show the result" in line


def test_a_change_a_release_meant_is_new_only_to_baselines_from_that_release_on():
    fleet = "vm  Low 7.0%"
    source = "".join(p.read_text() for p in (proof.ROOT / "checker" / "checks").glob("*.py"))
    for (check, variant, title, band), (since, _) in proof.MEANT.items():
        assert title in source and f'"{variant}"' in source
        said = {"title": title, "band": band, "check": check, "variant": variant}

        def lines(version, said=said, **other):
            new = _report(findings=[_finding(), _finding(**{**said, **other})])
            return proof.told(new, _report(), fleet, fleet, version)

        assert lines("0.3.0") == []
        assert len(lines(since)) == 1
        # Only as it was meant: not in another band, or of another kind.
        assert len(lines("0.3.0", band="high")) == 1
        assert len(lines("0.3.0", variant="other")) == 1


def test_the_fleet_page_s_doubts_start_as_looked_for():
    source = (proof.ROOT / "checker" / "cli.py").read_text()
    assert 'print(f"  {label}: {doubt}")' in source
    for start in proof.DOUBTS:
        assert f'"{start.removesuffix(": ")}"' in source
    for start in proof.STATE:
        assert f'print(f"  {start}{{' in source


def test_an_image_s_hash_is_read_from_each_maker_s_list():
    one, two = "a" * 64, "b" * 64
    ubuntu = f"{two} *ubuntu-24.04-minimal.img\n{one} *ubuntu-24.04.img\n"
    assert local_vm.listed_hash(ubuntu, "ubuntu-24.04.img") == one
    rocky = f"# Rocky-9.qcow2: 649199616 bytes\nSHA256 (Rocky-9.qcow2) = {one}\n"
    assert local_vm.listed_hash(rocky, "Rocky-9.qcow2") == one
    assert local_vm.listed_hash(f"{one}  Arch.qcow2", "Arch.qcow2") == one
    # A name that only holds it, or only starts like it, is another file.
    assert local_vm.listed_hash(f"{two}  Alma-ext4-latest.qcow2", "latest.qcow2") is None
    assert local_vm.listed_hash("", "Arch.qcow2") is None


def test_no_more_servers_run_at_once_than_fit(monkeypatch, tmp_path):
    monkeypatch.setattr(local_vm, "docker", lambda *_: str(tmp_path))

    def free(gigabytes):
        usage = type("Usage", (), {"free": gigabytes * 10**9})
        monkeypatch.setattr(local_vm.shutil, "disk_usage", lambda _: usage)

    free(1000)
    assert local_vm.at_once(["rocky9", "arch"], 9) == 2
    assert local_vm.at_once(["rocky9"]) == 1
    free(40)
    assert local_vm.at_once(["rocky9", "arch", "alma9"], 3) == 2
    free(15)
    with pytest.raises(RuntimeError, match="disk"):
        local_vm.at_once(["rocky9"], 1)
