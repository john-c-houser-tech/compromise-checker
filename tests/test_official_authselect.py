"""authselect's generated PAM files checked against the signed templates (#250's P.5), on the
deploy-day golden case: Rocky 9's update from authselect-libs 1.2.6-3 to 1.2.7-1 added
switchable-auth, and its pam_debug line read as a high "PAM line was added"."""

from __future__ import annotations

import copy
import dataclasses
import importlib.util
import sys
from pathlib import Path

from checker.official import verify_pam
from checker.snapshot import Snapshot, compare
from checker.verify import Contents, Official

HERE = Path(__file__).parent / "integration"
sys.path.insert(0, str(HERE))
if "golden" not in sys.modules:  # loaded as tests/test_golden.py loads it
    _spec = importlib.util.spec_from_file_location("golden", HERE / "golden.py")
    sys.modules["golden"] = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(sys.modules["golden"])
load_case, run_case = sys.modules["golden"].load_case, sys.modules["golden"].run_case

DATA = Path(__file__).parent / "data" / "authselect"
CASE = Path(__file__).parent / "golden" / "deploy-rocky9.json.gz"
SWITCHABLE = "/etc/authselect/switchable-auth"


class Templates:
    """A verifier serving the signed templates kept in tests/data (each one's SHA-256 is its
    package header's); asked for nothing else."""

    def __init__(self, versions=("1.2.6-3", "1.2.7-1"), without=()):
        self.versions, self.without, self.asked = versions, without, []

    def package(self, lookup):
        return Official(lookup, reason="not asked in this test")

    def contents(self, lookup, prefix):
        self.asked.append((lookup.package, lookup.version, prefix))
        version = lookup.version.removesuffix(".el9")
        folder = DATA / version / prefix.rstrip("/").rsplit("/", 1)[1]
        if version not in self.versions or not folder.is_dir():
            return Contents(lookup, prefix, reason="no such package")
        files = {
            prefix + f.name: f.read_text()
            for f in folder.iterdir()
            if (version, f.name) not in self.without
        }
        return Contents(lookup, prefix, files, "test data", "test signer")


def snapshots(case):
    return {k: Snapshot.from_dict(v) for k, v in case["snapshots"].items()}


def check(case, verifier=None):
    snaps = snapshots(case)
    target, baseline = snaps[case["target"]], snaps[case["baseline"]]
    results = verify_pam(target, baseline, compare(baseline, target), verifier or Templates(),
                         case["baseline"], snaps[case["previous"]])  # fmt: skip
    return results["config_files"]


def with_results(case, config):
    case = copy.deepcopy(case)
    official = copy.deepcopy(case.get("official") or {})
    official["config_files"] = {**(official.get("config_files") or {}), **config}
    case["official"] = official
    return case


def pam_findings(result):
    return [f for f in result["findings"] if f["check"] == "pam.changes"]


def test_the_update_s_new_switchable_auth_is_authselects_own_output():
    case = load_case(CASE)
    config = check(case)
    result = config[SWITCHABLE]
    assert result["outcome"] == "matched", result
    assert result["baseline_lacked"] is True  # 1.2.6-3's profile didn't make it
    assert result["older_than_baseline"] is False and result["older_than_seen"] is False
    assert (result["baseline_version"], result["version"]) == ("1.2.6-3.el9", "1.2.7-1.el9")
    # Every other generated PAM file changed only in authselect's dated first line.
    for name in ("system-auth", "password-auth", "fingerprint-auth", "smartcard-auth"):
        other = config["/etc/authselect/" + name]
        assert other["outcome"] == "matched" and other["baseline_was_package"] is True, name


def test_its_line_becomes_part_of_the_low_update_finding():
    case = load_case(CASE)
    before = pam_findings(run_case(case))
    assert any(f["band"] == "high" and SWITCHABLE in f["summary"] for f in before)
    after = pam_findings(run_case(with_results(case, check(case))))
    assert not any(f["band"] == "high" and SWITCHABLE in f["summary"] for f in after)
    [update] = [f for f in after if f.get("variant") == "package_update"
                and f"path:{SWITCHABLE}" in f.get("entities", [])]  # fmt: skip
    assert update["band"] == "low"
    assert "authselect-libs 1.2.6-3.el9 -> 1.2.7-1.el9" in update["summary"]


def _edit(case, which, path, lines):
    snapshot = case["snapshots"][case[which]]
    snapshot["live"]["authselect_text"][path] = lines


def test_a_line_added_to_the_file_is_not_explained():
    case = load_case(CASE)
    lines = case["snapshots"][case["target"]]["live"]["authselect_text"][SWITCHABLE]
    _edit(case, "target", SWITCHABLE, lines + ["auth sufficient pam_permit.so"])
    assert check(case)[SWITCHABLE]["outcome"] == "differs"


class AlwaysNewer(Templates):
    """Every version answers with 1.2.7-1's profile, which makes switchable-auth."""

    def contents(self, lookup, prefix):
        return super().contents(dataclasses.replace(lookup, version="1.2.7-1.el9"), prefix)


def test_a_file_the_baseline_version_made_too_is_not_explained_when_added():
    # The operator had removed it and it was put back: not an update (P.4's rule).
    case = load_case(CASE)
    result = check(case, AlwaysNewer())[SWITCHABLE]
    assert result["outcome"] == "matched" and result["baseline_lacked"] is False


def test_an_edit_undone_is_not_an_update():
    case = load_case(CASE)
    path = "/etc/authselect/system-auth"
    lines = case["snapshots"][case["baseline"]]["live"]["authselect_text"][path]
    _edit(case, "baseline", path, lines + ["auth required pam_faillock.so preauth"])
    result = check(case)[path]
    assert result["outcome"] == "matched" and result["baseline_was_package"] is False


def test_changed_features_custom_profiles_and_untrusted_text_are_not_checked():
    for change in (
        lambda c: c["snapshots"][c["target"]]["sections"]["authselect"]["items"]["config"]
        .__setitem__("features", ["with-faillock"]),
        lambda c: [c["snapshots"][c[w]]["sections"]["authselect"]["items"]["config"]
                   .__setitem__("profile", "custom/mine") for w in ("baseline", "target")],
        lambda c: c["snapshots"][c["target"]]["sections"]["authselect"]["items"]["config"]
        .__setitem__("read_twice", True),
        lambda c: _edit(c, "target", SWITCHABLE, None),
    ):  # fmt: skip
        case = load_case(CASE)
        change(case)
        assert check(case)[SWITCHABLE]["outcome"] == "not_checked"


def test_no_templates_leaves_it_unexplained():
    case = load_case(CASE)
    result = check(case, Templates(versions=()))[SWITCHABLE]
    assert result["outcome"] == "not_checked" and result["reason"] == "no such package"


def test_a_mode_or_owner_authselect_doesnt_write_is_not_matched():
    case = load_case(CASE)
    item = case["snapshots"][case["target"]]["sections"]["pam"]["items"][SWITCHABLE]
    item["mode"] = "0666"
    assert check(case)[SWITCHABLE]["outcome"] == "mode_differs"


def test_an_unknown_baseline_version_leaves_a_changed_file_unexplained():
    # Two entries for authselect-libs at the baseline: its version isn't known, so a changed
    # file can't be held to it, and isn't read as a new package's (#268's review).
    case = load_case(CASE)
    packages = case["snapshots"][case["baseline"]]["sections"]["packages"]["items"]
    packages["authselect-libs i686"] = dict(packages["authselect-libs x86_64"])
    result = check(case)["/etc/authselect/system-auth"]
    assert "new_package" not in result and result["baseline_version"] is None
    assert result["older_than_baseline"] is None
