"""checker.official: changed PAM modules checked against the distribution's packages (#189, V.4).

The verifier is a fake here (checker.verify has its own tests); what is
tested is which files are checked, how each lookup is held to the
baseline, and how the results are stored with the collection and used.
"""

from __future__ import annotations

import shutil
from types import SimpleNamespace

import pytest
from test_snapshot import add_bundle, host_records, rec

from checker import official
from checker.analysis import load_official
from checker.assess import analyze
from checker.snapshot import Section, Snapshot, compare
from checker.verify import Lookup, Official

needs_gpgv = pytest.mark.skipif(shutil.which("gpgv") is None, reason="gpgv isn't installed")

UNIX = "/usr/lib/x86_64-linux-gnu/security/pam_unix.so"
GOOD, BAD = "a" * 64, "b" * 64


def snap(
    *,
    os=("ubuntu", "24.04"),
    pam=None,
    owners=None,
    packages=None,
    packages_complete=True,
    merged=None,
    owners_complete=True,
):
    sections = {
        "host": Section({"os": {"id": os[0], "version_id": os[1]}} if os else {}),
        "pam": Section(dict(pam or {})),
        "packages": Section(dict(packages or {}), complete=packages_complete),
    }
    live = {"system_files_summary": {"merged_dirs": merged or {}}}
    if owners is not None:
        live["pam_owners"] = {"complete": owners_complete, "owners": owners}
    return Snapshot({"masking_version": 6, "full": True}, sections, live=live)


def owner(package="libpam-modules", arch="amd64", several=False):
    return {"package": package, "arch": arch, "several": several}


BEFORE = dict(
    pam={UNIX: {"sha256": GOOD, "size": 1}},
    owners={UNIX: owner()},
    packages={"libpam-modules amd64": {"version": "1.5.3-5ubuntu5.6", "manager": "dpkg"}},
)
AFTER = dict(
    pam={UNIX: {"sha256": BAD, "size": 2}},
    owners={UNIX: owner()},
    packages={"libpam-modules amd64": {"version": "1.5.3-5ubuntu5.7", "manager": "dpkg"}},
)


class FakeVerifier:
    """Answers with `files` for every lookup, and keeps what it was asked."""

    def __init__(self, files=None, reason="not there"):
        self.files, self.reason, self.asked = files, reason, []

    def package(self, lookup: Lookup) -> Official:
        self.asked.append(lookup)
        if self.files is None:
            return Official(lookup, reason=self.reason)
        return Official(lookup, dict(self.files), "https://archive.test/x.deb", "FPR")


def check(before, after, verifier):
    baseline, current = snap(**before), snap(**after)
    return official.verify_pam(current, baseline, compare(baseline, current), verifier, "b0")


def test_a_changed_module_matched_against_its_package_held_to_the_baseline():
    verifier = FakeVerifier({UNIX: {"sha256": BAD}})
    result = check(BEFORE, AFTER, verifier)["files"][UNIX]
    assert result["outcome"] == "matched"
    assert result["version"] == "1.5.3-5ubuntu5.7" and result["baseline_version"] == (
        "1.5.3-5ubuntu5.6"
    )
    assert result["older_than_baseline"] is False
    # Asked with the baseline's system and release, the package's own architecture.
    assert verifier.asked == [
        Lookup("ubuntu", "24.04", "libpam-modules", "1.5.3-5ubuntu5.7", "amd64")
    ]


def test_differs_and_not_found():
    assert (
        check(BEFORE, AFTER, FakeVerifier({UNIX: {"sha256": GOOD}}))["files"][UNIX]["outcome"]
        == "differs"
    )
    result = check(BEFORE, AFTER, FakeVerifier(None, "isn't in Ubuntu's archive"))["files"][UNIX]
    assert result["outcome"] == "not_checked" and "archive" in result["reason"]


def test_a_downgrade_is_marked():
    after = dict(AFTER, packages={"libpam-modules amd64": {"version": "1.5.3-5ubuntu5.1"}})
    result = check(BEFORE, after, FakeVerifier({UNIX: {"sha256": BAD}}))["files"][UNIX]
    assert result["older_than_baseline"] is True


@pytest.mark.parametrize(
    ("after", "before", "reason"),
    [
        # A 24.04 server claiming 22.04, to use 22.04's genuine module (#210's review).
        (dict(AFTER, os=("ubuntu", "22.04")), BEFORE, "isn't the baseline's"),
        (dict(AFTER, os=None), BEFORE, "doesn't say which system"),
        (dict(AFTER, owners={}), BEFORE, "no owning package"),
        (dict(AFTER, owners={UNIX: owner(several=True)}), BEFORE, "more than one package"),
        # An owner swap: another package that ships a genuine file at that path.
        (dict(AFTER, owners={UNIX: owner("evil-pam")}), BEFORE, "isn't the baseline's"),
        (dict(AFTER, owners={UNIX: owner(arch="i386")}), BEFORE, "isn't the baseline's"),
        (dict(AFTER, packages_complete=False), BEFORE, "collected whole"),
        (dict(AFTER, packages={}), BEFORE, "exactly one installed version"),
        (dict(AFTER, os=("debian", "12")), dict(BEFORE, os=("debian", "12")), "isn't covered"),
    ],
)
def test_lookups_not_held_to_the_baseline_are_not_checked(after, before, reason):
    verifier = FakeVerifier({UNIX: {"sha256": BAD}})
    result = check(before, after, verifier)["files"][UNIX]
    assert result["outcome"] == "not_checked" and reason in result["reason"], result
    assert verifier.asked == []  # nothing downloaded for a claim that isn't held


def test_an_owner_without_an_architecture_is_the_one_package_of_that_name():
    owners = {UNIX: owner("libpam-tmpdir", arch=None)}
    before = dict(BEFORE, owners=owners, packages={"libpam-tmpdir amd64": {"version": "1"}})
    after = dict(AFTER, owners=owners, packages={"libpam-tmpdir amd64": {"version": "2"}})
    verifier = FakeVerifier({UNIX: {"sha256": BAD}})
    assert check(before, after, verifier)["files"][UNIX]["outcome"] == "matched"
    assert verifier.asked[0].arch == "amd64" and verifier.asked[0].version == "2"
    two = dict(after, packages={"libpam-tmpdir amd64": {"version": "2"}, "libpam-tmpdir i386": {}})
    assert check(before, two, FakeVerifier())["files"][UNIX]["outcome"] == "not_checked"


def test_a_baseline_without_owners_doesnt_block_the_check():
    # Baselines from before owners were recorded (0.1.3): the owner can't be compared, but
    # the version is still held to the baseline's package list, and the result says so.
    before = dict(BEFORE, owners=None)
    result = check(before, AFTER, FakeVerifier({UNIX: {"sha256": BAD}}))["files"][UNIX]
    assert result["outcome"] == "matched" and result["baseline_owner_unknown"] is True
    assert result["baseline_version"] == "1.5.3-5ubuntu5.6"
    assert result["older_than_baseline"] is False
    older = dict(AFTER, packages={"libpam-modules amd64": {"version": "1.5.3-5ubuntu5.1"}})
    assert (
        check(before, older, FakeVerifier({UNIX: {"sha256": BAD}}))["files"][UNIX][
            "older_than_baseline"
        ]
        is True
    )
    # A module that was there, now claimed by a package that wasn't installed then.
    swapped = dict(
        AFTER, owners={UNIX: owner("evil-pam")}, packages={"evil-pam amd64": {"version": "1"}}
    )
    result = check(before, swapped, FakeVerifier({UNIX: {"sha256": BAD}}))["files"][UNIX]
    assert (
        result["outcome"] == "not_checked"
        and "wasn't installed at the baseline" in (result["reason"])
    )
    counted = official.summary(check(before, AFTER, FakeVerifier({UNIX: {"sha256": BAD}})))
    assert counted["baseline_owner_unknown"] == 1


def test_only_changed_or_new_regular_files_in_pam_module_directories():
    baseline = snap(**BEFORE)
    current = snap(
        **dict(
            AFTER,
            pam={
                UNIX: {"sha256": BAD, "size": 2},
                "/usr/lib/x86_64-linux-gnu/security/pam_new.so": {"sha256": GOOD},
                "/usr/lib/x86_64-linux-gnu/security/dir": {"type": "d"},
                "/etc/security/limits.conf": {"sha256": GOOD},
            },
        )
    )
    found = official.targets(current, compare(baseline, current))
    assert [(t.path, t.how) for t in found] == [
        ("/usr/lib/x86_64-linux-gnu/security/pam_new.so", "added"),
        (UNIX, "changed"),
    ]  # /etc/security/ isn't a module directory; the directory entry has no hash
    assert official.targets(current, None) == []
    same = snap(**dict(BEFORE, pam={UNIX: {"sha256": GOOD, "size": 1, "mtime": 9}}))
    assert official.targets(same, compare(baseline, same)) == []  # only the time changed


def test_merged_usr_paths_are_passed_on():
    after = dict(AFTER, merged={"/lib": "/usr/lib"})
    jammy = {"/lib/x86_64-linux-gnu/security/pam_unix.so": {"sha256": BAD}}
    assert check(BEFORE, after, FakeVerifier(jammy))["files"][UNIX]["outcome"] == "matched"


def test_stored_results_count_only_for_the_same_baseline_and_version():
    results = {"version": official.OFFICIAL_VERSION, "baseline_id": "b0", "files": {}}
    assert official.stored_is_current(results, "b0")
    assert not official.stored_is_current(results, "b1")
    assert not official.stored_is_current(dict(results, version=0), "b0")
    assert not official.stored_is_current(None, "b0")


def test_settings_build_the_verifier(tmp_path):
    from checker.evidence import Verify

    assert official.verifier_for(Verify(enabled=False), tmp_path) is None
    with pytest.raises(ValueError, match="can't be more than verify.seconds_per_run"):
        Verify(seconds_per_server=120, seconds_per_run=60)
    verifier = official.verifier_for(
        Verify(seconds_per_server=30, rocky="https://m.test/rocky/"), tmp_path
    )
    assert verifier.cache_dir == tmp_path / "cache" / "official-files"
    assert verifier.ubuntu.lists_dir == tmp_path / "cache" / "signed-lists"
    assert verifier.rpm.systems["rocky"]["current"] == "https://m.test/rocky/{major}"
    assert verifier.rpm.systems["rocky"]["keys"]["9"] == ("rocky-9",)


# --- With analyze: stored with the collection, used again ------------------------------------


def pam_records(sha256, version):
    return host_records(
        extra=[
            rec("pam", "module_file", path=UNIX, sha256=sha256, size=len(version), type="f"),
            rec("software", "package", manager="dpkg", name="libpam-modules", version=version,
                arch="amd64"),
            rec("system_files", "pam_module_owner", path=UNIX, package="libpam-modules",
                arch="amd64"),
            rec("system_files", "pam_owners_summary", complete=True, count=1),
        ]
    )  # fmt: skip


def test_analyze_checks_once_stores_the_results_and_a_rebuild_uses_them(home):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, pam_records(GOOD, "1.5.3-5ubuntu5.6"))
    analyze(store, "web01", identity, config.recipients)
    add_bundle(home, "b2", 10, pam_records(BAD, "1.5.3-5ubuntu5.7"))
    verifier = FakeVerifier({UNIX: {"sha256": BAD}})
    second = analyze(store, "web01", identity, config.recipients, verifier=verifier)
    assert second["official_files"]["counts"] == {"matched": 1}
    assert len(verifier.asked) == 1
    stored = load_official(store, store.bundle("b2"), identity)
    assert stored["files"][UNIX]["outcome"] == "matched" and stored["baseline_id"] == "b1"
    # Again, with no verifier at all (a report rebuilt): the stored results, nothing fetched.
    again = analyze(store, "web01", identity, config.recipients, "b2")
    assert again["official_files"]["counts"] == {"matched": 1}
    # With a verifier: still the stored results, not asked again.
    analyze(store, "web01", identity, config.recipients, "b2", verifier=verifier)
    assert len(verifier.asked) == 1


def test_analyze_says_when_changed_modules_werent_checked(home):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, pam_records(GOOD, "1.5.3-5ubuntu5.6"))
    analyze(store, "web01", identity, config.recipients)
    add_bundle(home, "b2", 10, pam_records(BAD, "1.5.3-5ubuntu5.7"))
    off = analyze(store, "web01", identity, config.recipients)
    assert off["official_files"] is None
    assert any("weren't checked" in n and "verify is off" in n for n in off["notes"])
    failed = analyze(
        store, "web01", identity, config.recipients, "b2",
        verifier=FakeVerifier(None, "couldn't download: no network"),
    )  # fmt: skip
    assert failed["official_files"]["counts"] == {"not_checked": 1}
    assert any("couldn't be checked" in n and "no network" in n for n in failed["notes"])


# --- From #213's reviews ---------------------------------------------------------------------


def test_a_changed_module_the_baseline_recorded_no_owner_for_is_not_checked():
    # The baseline listed its owners in full but not this one (unowned, or hand-installed).
    before = dict(BEFORE, owners={"/other": owner()})
    result = check(before, AFTER, FakeVerifier({UNIX: {"sha256": BAD}}))["files"][UNIX]
    assert "at the baseline" in result["reason"]
    # A baseline owner list cut short can't vouch: treated like a 0.1.3 baseline.
    cut = dict(BEFORE, owners={"/other": owner()}, owners_complete=False)
    result = check(cut, AFTER, FakeVerifier({UNIX: {"sha256": BAD}}))["files"][UNIX]
    assert result["outcome"] == "matched" and result["baseline_owner_unknown"] is True


def test_versions_unknown_at_the_baseline_are_said_to_be_unknown():
    incomplete = dict(BEFORE, packages_complete=False)
    result = check(incomplete, AFTER, FakeVerifier({UNIX: {"sha256": BAD}}))["files"][UNIX]
    assert result["baseline_version"] is None and result["older_than_baseline"] is None
    same = check(
        BEFORE, dict(AFTER, packages=BEFORE["packages"]), FakeVerifier({UNIX: {"sha256": BAD}})
    )
    assert same["files"][UNIX]["older_than_baseline"] is False  # the same version: not older


def test_an_added_module_from_a_package_new_since_the_baseline_says_so():
    new = "/usr/lib/x86_64-linux-gnu/security/pam_sss.so"
    after = dict(
        AFTER,
        pam={**AFTER["pam"], new: {"sha256": GOOD}},
        owners={**AFTER["owners"], new: owner("libpam-sss")},
        packages={**AFTER["packages"], "libpam-sss amd64": {"version": "2.9"}},
    )
    result = check(BEFORE, after, FakeVerifier({new: {"sha256": GOOD}}))["files"][new]
    assert result["outcome"] == "matched" and result["new_package"] is True
    assert result["older_than_baseline"] is None


def test_rocky_minor_releases_are_the_same_release_ubuntu_s_are_not():
    def rocky(release, version):
        return dict(
            os=("rocky", release),
            pam={"/usr/lib64/security/pam_unix.so": {"sha256": GOOD if version == "1" else BAD}},
            owners={"/usr/lib64/security/pam_unix.so": owner("pam", "x86_64")},
            packages={"pam x86_64": {"version": f"1.5.1-{version}.el9"}},
        )

    verifier = FakeVerifier({"/usr/lib64/security/pam_unix.so": {"sha256": BAD}})
    result = check(rocky("9.5", "1"), rocky("9.6", "2"), verifier)["files"]
    assert result["/usr/lib64/security/pam_unix.so"]["outcome"] == "matched"
    assert verifier.asked[0].release == "9.6"
    other = check(rocky("9.5", "1"), rocky("10.0", "2"), FakeVerifier())["files"]
    assert "isn't the baseline's" in other["/usr/lib64/security/pam_unix.so"]["reason"]


def test_the_package_s_architecture_and_duplicates_are_held():
    owners = {UNIX: owner("libpam-tmpdir", arch=None)}
    before = dict(BEFORE, owners=owners, packages={"libpam-tmpdir amd64": {"version": "1"}})
    after = dict(AFTER, owners=owners, packages={"libpam-tmpdir all": {"version": "2"}})
    result = check(before, after, FakeVerifier({UNIX: {"sha256": BAD}}))["files"][UNIX]
    assert "architecture isn't the baseline's" in result["reason"]
    twice = dict(AFTER, packages={"libpam-modules amd64": {"version": "2", "duplicate": True}})
    result = check(BEFORE, twice, FakeVerifier({UNIX: {"sha256": BAD}}))["files"][UNIX]
    assert "exactly one installed version" in result["reason"]


def test_odd_values_from_the_server_never_stop_the_step():
    result = check(BEFORE, dict(AFTER, merged=["/lib"]), FakeVerifier({UNIX: {"sha256": BAD}}))
    assert result["files"][UNIX]["outcome"] == "matched"

    class Broken:
        def package(self, lookup):
            raise RuntimeError("boom")

    result = check(BEFORE, AFTER, Broken())["files"][UNIX]
    assert result["outcome"] == "not_checked" and "RuntimeError" in result["reason"]
    assert result["sha256"] == BAD


def test_one_package_update_is_asked_about_once():
    paths = [f"/usr/lib/x86_64-linux-gnu/security/pam_{i}.so" for i in range(40)]
    before = dict(
        BEFORE, pam={p: {"sha256": GOOD} for p in paths}, owners={p: owner() for p in paths}
    )
    after = dict(AFTER, pam={p: {"sha256": BAD} for p in paths}, owners={p: owner() for p in paths})
    verifier = FakeVerifier({p: {"sha256": BAD} for p in paths})
    found = check(before, after, verifier)["files"]
    assert len(found) == 40 and len(verifier.asked) == 1


def test_failures_on_this_machine_s_side_are_marked_and_asked_again():
    class Offline(FakeVerifier):
        def package(self, lookup):
            self.asked.append(lookup)
            return Official(
                lookup, reason="couldn't download: no network", transient=True, offline=True
            )

    class Slow(FakeVerifier):
        def package(self, lookup):
            return Official(lookup, reason="couldn't download: out of time", transient=True)

    results = check(BEFORE, AFTER, Offline())
    assert results["files"][UNIX]["transient"] is True
    assert results["files"][UNIX]["offline"] is True
    assert official.stored_is_current(results, "b0")
    assert not official.stored_is_current(results, "b0", retrying=True)
    assert official.summary(results)["transient"] == 1
    assert official.unreachable({"official_files": official.summary(results)})
    # Out of time is asked again too, but doesn't stop the run's other hosts.
    slow = check(BEFORE, AFTER, Slow())
    assert slow["files"][UNIX]["transient"] is True and "offline" not in slow["files"][UNIX]
    assert "starved" not in slow["files"][UNIX]

    class Starved(FakeVerifier):
        def package(self, lookup):
            return Official(lookup, reason="the run's time", transient=True, starved=True)

    starved = check(BEFORE, AFTER, Starved())
    assert starved["files"][UNIX]["starved"] is True
    assert official.summary(starved)["starved"] == 1
    assert official.unfinished({"official_files": official.summary(starved)})
    assert not official.unfinished({"official_files": official.summary(slow)})
    assert not official.stored_is_current(slow, "b0", retrying=True)
    assert not official.unreachable({"official_files": official.summary(slow)})
    matched = check(BEFORE, AFTER, FakeVerifier({UNIX: {"sha256": BAD}}))
    assert not official.unreachable({"official_files": official.summary(matched)})
    assert not official.unreachable({"official_files": None}) and not official.unreachable(None)


def test_older_versions_can_be_turned_off(tmp_path):
    from checker.evidence import Verify

    verifier = official.verifier_for(Verify(older_versions=False), tmp_path)
    assert verifier.ubuntu.snapshot is None and verifier.ubuntu.launchpad is None
    assert verifier.rpm.vaults is False


def test_analyze_asks_again_after_a_failure_on_this_machine_s_side(home):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, pam_records(GOOD, "1.5.3-5ubuntu5.6"))
    analyze(store, "web01", identity, config.recipients)
    add_bundle(home, "b2", 10, pam_records(BAD, "1.5.3-5ubuntu5.7"))

    class Offline(FakeVerifier):
        def package(self, lookup):
            self.asked.append(lookup)
            return Official(lookup, reason="couldn't download: no network", transient=True)

    analyze(store, "web01", identity, config.recipients, verifier=Offline())
    good = FakeVerifier({UNIX: {"sha256": BAD}})
    again = analyze(store, "web01", identity, config.recipients, "b2", verifier=good)
    assert again["official_files"]["counts"] == {"matched": 1} and len(good.asked) == 1


def test_config_show_says_what_is_downloaded_and_from_where():
    from checker.evidence import Config, Verify
    from checker.settings import describe

    def line(**verify):
        config = Config(recipients=["age1x"], verify=Verify(**verify))
        return next(s for s in describe(config) if s.startswith("PAM modules"))

    assert "the distributions' own servers" in line() and "snapshot.ubuntu.com" in line()
    assert "your mirrors (https://m.test/u)" in line(ubuntu_archive="https://m.test/u")
    assert "aren't looked for" in line(older_versions=False)
    assert "not checked" in line(enabled=False)


# === V.5: pam.changes judged by the results ==================================================


def pam_findings(before, after, verifier=None, official_override=None, previous=None, raw=False):
    from checker.checks import Context, run_checks

    baseline, current = snap(**before), snap(**after)
    diff = compare(baseline, current)
    earlier = snap(**previous) if previous else None
    results = (
        official_override
        if official_override is not None
        else (
            official.verify_pam(current, baseline, diff, verifier, "b0", earlier)
            if verifier
            else None
        )
    )
    context = Context(
        host="web01", bundle_id="b2", events=[], snapshot=current, baseline_id="b0",
        since_baseline=diff, baseline_snapshot=baseline, official=results,
    )  # fmt: skip
    found, ran = run_checks(context)
    assert not [r for r in ran if r["status"].startswith("failed")], ran
    pam = [f for f in found if f.check == "pam.changes"]
    return (pam, results) if raw else pam


def titles(found):
    return sorted((f.band, f.title) for f in found)


def test_an_ordinary_update_is_one_low_finding():
    paths = [f"/usr/lib/x86_64-linux-gnu/security/pam_{i}.so" for i in range(46)]
    before = dict(
        BEFORE, pam={p: {"sha256": GOOD} for p in paths}, owners={p: owner() for p in paths}
    )
    after = dict(AFTER, pam={p: {"sha256": BAD} for p in paths}, owners={p: owner() for p in paths})
    found = pam_findings(before, after, FakeVerifier({p: {"sha256": BAD} for p in paths}))
    assert titles(found) == [("low", "PAM modules updated by Ubuntu's own packages")]
    assert found[0].variant == "official_update" and len(found[0].evidence) == 46
    assert "libpam-modules 1.5.3-5ubuntu5.6 -> 1.5.3-5ubuntu5.7" in found[0].summary
    # Without the results (verify off): 46 high findings, as before.
    unchecked = pam_findings(before, after)
    assert {f.band for f in unchecked} == {"high"} and len(unchecked) == 46


def test_genuine_files_that_aren_t_an_ordinary_update_are_medium():
    older = dict(AFTER, packages={"libpam-modules amd64": {"version": "1.5.3-5ubuntu5.1"}})
    found = pam_findings(BEFORE, older, FakeVerifier({UNIX: {"sha256": BAD}}))
    assert titles(found) == [("medium", "PAM was moved back to an older Ubuntu package")]
    assert "older than the baseline's 1.5.3-5ubuntu5.6" in found[0].summary
    unknown = dict(BEFORE, packages_complete=False)
    found = pam_findings(unknown, AFTER, FakeVerifier({UNIX: {"sha256": BAD}}))
    assert [f.variant for f in found] == ["version_unknown"] and found[0].band == "medium"
    new = "/usr/lib/x86_64-linux-gnu/security/pam_sss.so"
    added = dict(
        BEFORE,
        pam={**BEFORE["pam"], new: {"sha256": GOOD}},
        owners={**BEFORE["owners"], new: owner("libpam-sss")},
        packages={**BEFORE["packages"], "libpam-sss amd64": {"version": "2.9"}},
    )
    found = pam_findings(
        BEFORE, added, FakeVerifier({new: {"sha256": GOOD}, UNIX: {"sha256": GOOD}})
    )
    assert [(f.band, f.variant) for f in found] == [("medium", "new_package")]


def test_a_module_that_isn_t_the_package_s_file_is_high():
    found = pam_findings(BEFORE, AFTER, FakeVerifier({UNIX: {"sha256": GOOD}}))
    assert titles(found) == [
        ("high", "A PAM module differs from Ubuntu's package for the installed version")
    ]
    assert found[0].variant == "differs"


def test_what_couldn_t_be_checked_stays_high_and_says_why():
    found = pam_findings(BEFORE, AFTER, FakeVerifier(None, "isn't in Ubuntu's archive"))
    assert titles(found) == [("high", "A PAM module file changed")]
    assert "not checked against Ubuntu's package: isn't in Ubuntu's archive" in found[0].summary
    swapped = dict(AFTER, owners={UNIX: owner("evil-pam")})
    found = pam_findings(BEFORE, swapped, FakeVerifier({UNIX: {"sha256": BAD}}))
    assert "owning package isn't the baseline's" in found[0].summary and found[0].band == "high"


def test_a_result_for_another_file_counts_for_nothing():
    results = check(BEFORE, AFTER, FakeVerifier({UNIX: {"sha256": BAD}}))
    results["files"][UNIX]["sha256"] = GOOD  # made for a file other than the one collected now
    found = pam_findings(BEFORE, AFTER, official_override=results)
    assert titles(found) == [("high", "A PAM module file changed")]


def test_the_assessment_of_a_routine_update_is_no_longer_a_break_in(home):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, pam_records(GOOD, "1.5.3-5ubuntu5.6"))
    analyze(store, "web01", identity, config.recipients)
    add_bundle(home, "b2", 10, pam_records(BAD, "1.5.3-5ubuntu5.7"))
    off = analyze(store, "web01", identity, config.recipients)
    assert [f["band"] for f in off["findings"] if f["check"] == "pam.changes"] == ["high"]
    on = analyze(
        store, "web01", identity, config.recipients, "b2",
        verifier=FakeVerifier({UNIX: {"sha256": BAD}}),
    )  # fmt: skip
    pam = [f for f in on["findings"] if f["check"] == "pam.changes"]
    assert [(f["band"], f["variant"]) for f in pam] == [("low", "official_update")]
    assert on["score"]["probability"] < off["score"]["probability"]


# --- From #214's reviews ----------------------------------------------------------------------


def test_going_back_below_a_version_seen_since_the_baseline_is_a_downgrade():
    # Baseline 5.6, last collection 5.9 (a fix), now the genuine 5.7 files: newer than the
    # baseline's, older than what was seen since.
    seen = dict(AFTER, packages={"libpam-modules amd64": {"version": "1.5.3-5ubuntu5.9"}})
    back = dict(AFTER, packages={"libpam-modules amd64": {"version": "1.5.3-5ubuntu5.7"}})
    found, results = pam_findings(
        BEFORE, back, FakeVerifier({UNIX: {"sha256": BAD}}), previous=seen, raw=True
    )
    assert [(f.band, f.variant) for f in found] == [("medium", "downgrade")]
    assert "older than 1.5.3-5ubuntu5.9, seen since the baseline" in found[0].summary
    # Carried on: the next collection's previous one is this one; its results remember 5.9.
    baseline, current = snap(**BEFORE), snap(**back)
    again = official.verify_pam(
        current, baseline, compare(baseline, current), FakeVerifier({UNIX: {"sha256": BAD}}),
        "b0", snap(**back), results,
    )  # fmt: skip
    assert again["files"][UNIX]["older_than_seen"] is True


def test_an_os_id_that_isn_t_text_can_t_stop_the_check():
    odd = dict(AFTER, os=None)
    for verifier in (None, FakeVerifier({UNIX: {"sha256": BAD}})):
        current = snap(**odd)
        current.sections["host"].items["os"] = {"id": ["ubuntu"], "version_id": "24.04"}
        from checker.checks import Context, run_checks

        baseline = snap(**BEFORE)
        context = Context(
            host="h", bundle_id="b2", events=[], snapshot=current, baseline_id="b0",
            since_baseline=compare(baseline, current), baseline_snapshot=baseline,
            official=None if verifier is None else {"files": {}},
        )  # fmt: skip
        found, ran = run_checks(context)
        assert not [r for r in ran if r["status"].startswith("failed")]
        assert any(f.check == "pam.changes" and f.band == "high" for f in found)


def test_the_update_s_finding_joins_no_group_in_scoring():
    from checker.scoring import score

    def finding(check, band, entities, variant=None):
        return {"check": check, "band": band, "category": "compromise indicator",
                "entities": entities, "variant": variant, "title": check}  # fmt: skip

    two = [
        finding("package.changed", "high", ["path:/a"]),
        finding("files.privileged", "high", ["path:/b"]),
    ]
    joined = [*two, finding("pam.changes", "low", ["path:/a", "path:/b"], "official_update")]
    assert score(joined)["probability"] >= score(two)["probability"]


def test_a_whitelist_rule_must_name_differs_to_cover_it():
    from checker.whitelist import Match, matches

    differs = {"check": "pam.changes", "variant": "differs", "entities": [f"path:{UNIX}"]}
    assert not matches(Match(check="pam.changes", path=UNIX), differs)
    assert matches(Match(check="pam.changes", variant="differs", path=UNIX), differs)
    changed = dict(differs, variant="changed")
    assert matches(Match(check="pam.changes", path=UNIX), changed)
    moved = dict(differs, variant="owner_changed")  # #217: how a swap would be hidden
    assert not matches(Match(check="pam.changes", path=UNIX), moved)


def test_a_genuine_file_whose_mode_or_owner_changed_stays_high():
    after = dict(AFTER, pam={UNIX: {"sha256": BAD, "size": 2, "mode": "0666", "uid": 33}})
    found = pam_findings(BEFORE, after, FakeVerifier({UNIX: {"sha256": BAD}}))
    assert [(f.band, f.variant) for f in found] == [("high", "changed")]
    assert "its content is Ubuntu's, but it is writable by others than root, uid 33" in (
        found[0].summary
    )


def test_new_package_only_when_the_baseline_s_list_shows_it_wasn_t_there():
    new = "/usr/lib/x86_64-linux-gnu/security/pam_extra.so"
    added = dict(
        AFTER, pam={**AFTER["pam"], new: {"sha256": GOOD}},
        owners={**AFTER["owners"], new: owner("libpam-extra")},
        packages={**AFTER["packages"], "libpam-extra amd64": {"version": "1"}},
    )  # fmt: skip
    incomplete = dict(BEFORE, packages_complete=False)
    found = pam_findings(
        incomplete, added, FakeVerifier({new: {"sha256": GOOD}, UNIX: {"sha256": BAD}})
    )
    assert {f.variant for f in found} == {"version_unknown"}


def test_a_mix_is_reported_as_a_mix():
    other = "/usr/lib/x86_64-linux-gnu/security/pam_permit.so"
    before = dict(BEFORE, pam={UNIX: {"sha256": GOOD}, other: {"sha256": GOOD}},
                  owners={UNIX: owner(), other: owner()})  # fmt: skip
    after = dict(AFTER, pam={UNIX: {"sha256": BAD}, other: {"sha256": BAD}},
                 owners={UNIX: owner(), other: owner()})  # fmt: skip
    found = pam_findings(
        before, after, FakeVerifier({UNIX: {"sha256": BAD}, other: {"sha256": GOOD}})
    )
    assert titles(found) == [
        ("high", "A PAM module differs from Ubuntu's package for the installed version"),
        ("low", "PAM modules updated by Ubuntu's own packages"),
    ]


def test_an_added_file_from_a_package_that_was_there_is_part_of_the_update():
    new = "/usr/lib/x86_64-linux-gnu/security/pam_new.so"
    after = dict(AFTER, pam={**AFTER["pam"], new: {"sha256": GOOD}},
                 owners={**AFTER["owners"], new: owner()})  # fmt: skip
    found = pam_findings(
        BEFORE, after, FakeVerifier({UNIX: {"sha256": BAD}, new: {"sha256": GOOD}})
    )
    assert titles(found) == [("low", "PAM modules updated by Ubuntu's own packages")]
    assert len(found[0].evidence) == 2


def test_the_same_version_with_its_files_replaced_says_so():
    same = dict(AFTER, packages=BEFORE["packages"])
    found = pam_findings(BEFORE, same, FakeVerifier({UNIX: {"sha256": BAD}}))
    assert "1.5.3-5ubuntu5.6 (the same version, its files replaced)" in found[0].summary


def test_reasons_say_why_a_module_wasn_t_checked():
    found = pam_findings(BEFORE, AFTER, FakeVerifier({UNIX: {"link": "pam_x.so"}}))
    assert "its package has a link there, not a file" in found[0].summary
    found = pam_findings(BEFORE, AFTER, FakeVerifier({"/elsewhere": {"sha256": BAD}}))
    assert "its package has no such file" in found[0].summary
    results = check(BEFORE, AFTER, FakeVerifier({UNIX: {"sha256": BAD}}))
    results["files"][UNIX]["sha256"] = GOOD
    found = pam_findings(BEFORE, AFTER, official_override=results)
    assert "the result was for another copy of the file" in found[0].summary
    new = "/usr/lib/x86_64-linux-gnu/security/pam_new.so"
    added = dict(AFTER, pam={**AFTER["pam"], new: {"sha256": GOOD}},
                 owners={**AFTER["owners"], new: owner("evil")})  # fmt: skip
    found = pam_findings(BEFORE, added, FakeVerifier({UNIX: {"sha256": BAD}}))
    new_one = next(f for f in found if new in f.summary)
    assert new_one.variant == "added" and "exactly one installed version" in new_one.summary


def test_rocky_and_alma_name_themselves():
    def rocky(system, version, digest):
        return dict(
            os=(system, "9.6"),
            pam={"/usr/lib64/security/pam_unix.so": {"sha256": digest}},
            owners={"/usr/lib64/security/pam_unix.so": owner("pam", "x86_64")},
            packages={"pam x86_64": {"version": version}},
        )

    for system, name in (("rocky", "Rocky Linux"), ("almalinux", "AlmaLinux")):
        found = pam_findings(
            rocky(system, "1.5.1-1.el9", GOOD), rocky(system, "1.5.1-2.el9", BAD),
            FakeVerifier({"/usr/lib64/security/pam_unix.so": {"sha256": BAD}}),
        )  # fmt: skip
        assert titles(found) == [("low", f"PAM modules updated by {name}'s own packages")]


@needs_gpgv
def test_a_run_past_an_unreachable_host_still_answers_from_the_cache(tmp_path):
    from checker.evidence import Verify

    cached = official.verifier_for(Verify(), tmp_path, cached_only=True)
    result = cached.package(Lookup("rocky", "9", "pam", "1.5.1-1.el9", "x86_64"))
    assert result.transient and "out of reach this run" in result.reason


@needs_gpgv
def test_a_run_s_download_time_is_shared_and_past_it_the_cache_answers(tmp_path):
    from checker.evidence import Verify
    from checker.verify.fetch import HttpFetcher

    settings = Verify(seconds_per_server=30, seconds_per_run=90)
    clock = official.run_clock(settings)
    assert clock.seconds == 90 and official.run_clock(Verify(enabled=False)) is None
    first = official.verifier_for(settings, tmp_path, run=clock)
    assert isinstance(first.fetcher, HttpFetcher) and first.fetcher.run is clock
    assert first.fetcher.deadline == 30
    clock.used = 80  # earlier servers' downloads
    assert first.fetcher.left() <= 10  # cut to what is left of the run
    clock.used = 90
    late = official.verifier_for(settings, tmp_path, run=clock)
    result = late.package(Lookup("rocky", "9", "pam", "1.5.1-1.el9", "x86_64"))
    # Marked to be asked again (stored_is_current retries transient results).
    assert result.transient and not result.found
    assert "this run's 90 seconds for package downloads" in result.reason
    assert "verify.seconds_per_run" in result.reason
    assert result.starved and not result.offline
    # Out of reach wins its own reason; no clock, no cap.
    down = official.verifier_for(settings, tmp_path, cached_only=True, run=clock)
    assert down.package(Lookup("rocky", "9", "pam", "1.5.1-4.el9", "x86_64")).starved
    assert (
        "out of reach" in down.package(Lookup("rocky", "9", "pam", "1.5.1-2.el9", "x86_64")).reason
    )
    assert official.verifier_for(settings, tmp_path).fetcher.run is None
    # Past the cap the run's other hosts keep the cap's reason: it isn't
    # "out of reach", so the breaker never trips on it.
    for package in ("pam", "pam-libs"):
        later = official.verifier_for(settings, tmp_path, run=clock)
        missed = later.package(Lookup("rocky", "9", package, "1.5.1-3.el9", "x86_64"))
        assert "verify.seconds_per_run" in missed.reason and not missed.offline


# --- From V.6's proof on real servers ---------------------------------------------------------


def test_a_re_created_link_is_checked_by_its_target():
    # Rocky: pam_unix_acct.so -> pam_unix.so, re-created by every pam update.
    link = "/usr/lib/x86_64-linux-gnu/security/pam_unix_acct.so"
    before = dict(BEFORE, pam={**BEFORE["pam"], link: {"type": "l", "link_target": "pam_unix.so",
                  "inode": 1}}, owners={**BEFORE["owners"], link: owner()})  # fmt: skip
    after = dict(AFTER, pam={**AFTER["pam"], link: {"type": "l", "link_target": "pam_unix.so",
                 "inode": 2}}, owners={**AFTER["owners"], link: owner()})  # fmt: skip
    package = {UNIX: {"sha256": BAD}, link: {"link": "pam_unix.so"}}
    found = pam_findings(before, after, FakeVerifier(package))
    assert titles(found) == [("low", "PAM modules updated by Ubuntu's own packages")]
    assert len(found[0].evidence) == 2
    # Pointed elsewhere (at pam_permit.so): not the package's link.
    moved = dict(after, pam={**after["pam"], link: {"type": "l", "link_target": "pam_permit.so",
                 "inode": 2}})  # fmt: skip
    found = pam_findings(before, moved, FakeVerifier(package))
    assert ("high", "A PAM module differs from Ubuntu's package for the installed version") in (
        titles(found)
    )


def test_an_added_file_s_own_mode_and_owner_aren_t_changes():
    # Ubuntu: pam_userdb.so arrives with an update; its record has mode and owner fields.
    new = "/usr/lib/x86_64-linux-gnu/security/pam_userdb.so"
    after = dict(
        AFTER,
        pam={**AFTER["pam"], new: {"sha256": GOOD, "mode": "0644", "uid": 0, "gid": 0}},
        owners={**AFTER["owners"], new: owner()},
    )
    found = pam_findings(
        BEFORE, after, FakeVerifier({UNIX: {"sha256": BAD}, new: {"sha256": GOOD}})
    )
    assert titles(found) == [("low", "PAM modules updated by Ubuntu's own packages")]


# --- From #215's reviews: dangerous modes and owners -----------------------------------------


def test_an_added_module_anyone_can_write_or_not_root_s_is_high():
    new = "/usr/lib/x86_64-linux-gnu/security/pam_userdb.so"
    for bad in ({"mode": "0666"}, {"mode": "4755"}, {"uid": 1000}, {"gid": 1000}):
        item = {"sha256": GOOD, "mode": "0644", "uid": 0, "gid": 0, **bad}
        after = dict(
            AFTER, pam={**AFTER["pam"], new: item}, owners={**AFTER["owners"], new: owner()}
        )
        found = pam_findings(
            BEFORE, after, FakeVerifier({UNIX: {"sha256": BAD}, new: {"sha256": GOOD}})
        )
        flagged = [f for f in found if new in f.summary]
        assert [(f.band, f.variant) for f in flagged] == [("high", "added")], bad


def test_a_mode_or_owner_change_alone_is_high_when_it_leaves_the_module_dangerous():
    same = {"sha256": GOOD, "size": 1}
    before = dict(BEFORE, pam={UNIX: dict(same, mode="0644", uid=0)})
    opened = dict(AFTER, pam={UNIX: dict(same, mode="0666", uid=0)}, packages=BEFORE["packages"])
    found = pam_findings(before, opened, FakeVerifier({UNIX: {"sha256": GOOD}}))
    assert [(f.band, f.variant) for f in found] == [("high", "changed")]
    assert "writable by others than root" in found[0].summary
    harmless = dict(opened, pam={UNIX: dict(same, mode="0755", uid=0)})
    assert pam_findings(before, harmless, FakeVerifier({UNIX: {"sha256": GOOD}})) == []


def test_a_harmless_mode_change_with_an_update_is_still_the_update():
    before = dict(BEFORE, pam={UNIX: {"sha256": GOOD, "size": 1, "mode": "0644", "uid": 0}})
    after = dict(AFTER, pam={UNIX: {"sha256": BAD, "size": 2, "mode": "0755", "uid": 0}})
    found = pam_findings(before, after, FakeVerifier({UNIX: {"sha256": BAD}}))
    assert titles(found) == [("low", "PAM modules updated by Ubuntu's own packages")]


# === V.7: every module, not only changed ones ================================================


OTHER = "/usr/lib/x86_64-linux-gnu/security/pam_permit.so"


def test_unchanged_modules_are_checked_and_the_genuine_ones_say_nothing():
    before = dict(BEFORE, pam={**BEFORE["pam"], OTHER: {"sha256": GOOD}},
                  owners={**BEFORE["owners"], OTHER: owner()})  # fmt: skip
    after = dict(AFTER, pam={**AFTER["pam"], OTHER: {"sha256": GOOD}},
                 owners={**AFTER["owners"], OTHER: owner()})  # fmt: skip
    verifier = FakeVerifier({UNIX: {"sha256": BAD}, OTHER: {"sha256": GOOD}})
    found, results = pam_findings(before, after, verifier, raw=True)
    assert results["files"][OTHER]["how"] == "unchanged"
    assert results["files"][OTHER]["outcome"] == "matched"
    assert titles(found) == [("low", "PAM modules updated by Ubuntu's own packages")]
    assert len(verifier.asked) == 1  # one package version, however many modules
    counted = official.summary(results)
    assert counted["counts"] == {"matched": 1} and counted["unchanged"] == {"matched": 1}


def test_a_module_swapped_before_the_baseline_is_high():
    # pam_permit.so's genuine content is GOOD; the server has had BAD there since before the
    # baseline, so nothing changed and only the package can show it.
    trojan = {"sha256": BAD}
    before = dict(BEFORE, pam={**BEFORE["pam"], OTHER: trojan},
                  owners={**BEFORE["owners"], OTHER: owner()})  # fmt: skip
    after = dict(AFTER, pam={**AFTER["pam"], OTHER: trojan},
                 owners={**AFTER["owners"], OTHER: owner()})  # fmt: skip
    found = pam_findings(
        before, after, FakeVerifier({UNIX: {"sha256": BAD}, OTHER: {"sha256": GOOD}})
    )
    swapped = [f for f in found if OTHER in f.summary]
    assert [(f.band, f.variant) for f in swapped] == [("high", "differs")]
    assert "unchanged since the baseline" in swapped[0].summary
    assert swapped[0].evidence == [{"item": ["pam", OTHER]}]


def test_the_first_collection_is_checked_against_itself():
    from checker.checks import Context, run_checks

    current = snap(**dict(BEFORE, pam={UNIX: {"sha256": BAD}}))
    results = official.verify_pam(current, None, None, FakeVerifier({UNIX: {"sha256": GOOD}}), "b1")
    assert results["files"][UNIX]["how"] == "unchanged"
    context = Context(host="h", bundle_id="b1", events=[], snapshot=current, baseline_id="b1",
                      official=results)  # fmt: skip
    found, _ = run_checks(context)
    pam = [f for f in found if f.check == "pam.changes"]
    assert [(f.band, f.variant) for f in pam] == [("high", "differs")]
    assert "found at the first check, before any baseline" in pam[0].summary
    genuine = official.verify_pam(current, None, None, FakeVerifier({UNIX: {"sha256": BAD}}), "b1")
    context = Context(host="h", bundle_id="b1", events=[], snapshot=current, baseline_id="b1",
                      official=genuine)  # fmt: skip
    assert [f for f in run_checks(context)[0] if f.check == "pam.changes"] == []


def test_an_unchanged_module_that_can_t_be_checked_says_nothing():
    before = dict(BEFORE, pam={**BEFORE["pam"], OTHER: {"sha256": BAD}},
                  owners={**BEFORE["owners"], OTHER: owner()})  # fmt: skip
    after = dict(AFTER, pam={**AFTER["pam"], OTHER: {"sha256": BAD}},
                 owners={**AFTER["owners"], OTHER: owner()})  # fmt: skip
    found = pam_findings(before, after, FakeVerifier(None, "isn't in Ubuntu's archive"))
    assert not [f for f in found if OTHER in f.summary]


def test_analyze_catches_a_swapped_module_at_the_first_collection(home):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, pam_records(BAD, "1.5.3-5ubuntu5.6"))
    first = analyze(store, "web01", identity, config.recipients,
                    verifier=FakeVerifier({UNIX: {"sha256": GOOD}}))  # fmt: skip
    pam = [f for f in first["findings"] if f["check"] == "pam.changes"]
    assert [(f["band"], f["variant"]) for f in pam] == [("high", "differs")]
    assert first["official_files"]["unchanged"] == {"differs": 1}
    assert not any("weren't checked" in n or "couldn't be checked" in n for n in first["notes"])


# --- From #216's reviews ----------------------------------------------------------------------


def test_cache_hits_don_t_hide_servers_out_of_reach():
    summary = {"counts": {"not_checked": 46}, "unchanged": {"matched": 5}, "transient": 46,
               "offline": 46, "downloaded": 0}  # fmt: skip
    assert official.unreachable({"official_files": summary})
    assert not official.unreachable({"official_files": dict(summary, offline=0)})
    assert not official.unreachable({"official_files": dict(summary, downloaded=1)})

    class Cached(FakeVerifier):
        def package(self, lookup):
            found = super().package(lookup)
            found.cached = True
            return found

    results = check(BEFORE, AFTER, Cached({UNIX: {"sha256": BAD}}))
    assert results["files"][UNIX]["cached"] is True
    assert official.summary(results)["downloaded"] == 0


def test_a_swapped_module_whose_mode_changed_is_reported_once():
    trojan = {"sha256": BAD, "mode": "0644", "uid": 0}
    before = dict(BEFORE, pam={**BEFORE["pam"], OTHER: trojan},
                  owners={**BEFORE["owners"], OTHER: owner()})  # fmt: skip
    after = dict(AFTER, pam={**AFTER["pam"], OTHER: dict(trojan, mode="0666")},
                 owners={**AFTER["owners"], OTHER: owner()})  # fmt: skip
    found = pam_findings(
        before, after, FakeVerifier({UNIX: {"sha256": BAD}, OTHER: {"sha256": GOOD}})
    )
    assert len([f for f in found if OTHER in f.summary]) == 1


def test_a_rebuilt_report_keeps_results_from_an_earlier_version():
    older = {"version": 2, "baseline_id": "b0", "files": {}}
    assert official.stored_is_current(older, "b0")  # no verifier: kept
    assert not official.stored_is_current(older, "b0", retrying=True)  # with one: checked again
    assert not official.stored_is_current(dict(older, version=1), "b0")


def test_the_baseline_itself_isn_t_called_a_first_check():
    from checker.checks import Context, run_checks

    current = snap(**dict(BEFORE, pam={UNIX: {"sha256": BAD}}))
    results = official.verify_pam(current, None, None, FakeVerifier({UNIX: {"sha256": GOOD}}), "b1")
    context = Context(host="h", bundle_id="b1", events=[], snapshot=current, baseline_id="b1",
                      official=results, no_baseline="this bundle is the baseline")  # fmt: skip
    pam = [f for f in run_checks(context)[0] if f.check == "pam.changes"]
    assert "found without a comparison with the baseline" in pam[0].summary


# --- #216, John's decision: what the package says against the server, and coverage ----------


def test_an_unchanged_module_its_package_doesn_t_ship_or_ships_as_a_link_is_high():
    # The trojan's dpkg list entry moved to a package that doesn't ship it; or a regular file
    # where the package (Rocky) has its link.
    for package_files, says in (
        ({UNIX: {"sha256": BAD}}, "has no such file"),
        ({UNIX: {"sha256": BAD}, OTHER: {"link": "pam_unix.so"}}, "has a link there, not a file"),
    ):
        before = dict(BEFORE, pam={**BEFORE["pam"], OTHER: {"sha256": BAD}},
                      owners={**BEFORE["owners"], OTHER: owner()})  # fmt: skip
        after = dict(AFTER, pam={**AFTER["pam"], OTHER: {"sha256": BAD}},
                     owners={**AFTER["owners"], OTHER: owner()})  # fmt: skip
        found = [
            f
            for f in pam_findings(before, after, FakeVerifier(package_files))
            if OTHER in f.summary
        ]
        assert [(f.band, f.variant) for f in found] == [("high", "differs")], says
        assert says in found[0].summary


def test_a_ghost_file_isn_t_a_file_the_package_lacks():
    before = dict(BEFORE, pam={**BEFORE["pam"], OTHER: {"sha256": BAD}},
                  owners={**BEFORE["owners"], OTHER: owner()})  # fmt: skip
    after = dict(AFTER, pam={**AFTER["pam"], OTHER: {"sha256": BAD}},
                 owners={**AFTER["owners"], OTHER: owner()})  # fmt: skip
    found = pam_findings(
        before, after, FakeVerifier({UNIX: {"sha256": BAD}, OTHER: {"ghost": True}})
    )
    assert not [f for f in found if OTHER in f.summary]


def test_unchanged_modules_that_can_t_be_checked_are_a_coverage_note(home):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, pam_records(GOOD, "1.5.3-5ubuntu5.6"))
    first = analyze(store, "web01", identity, config.recipients,
                    verifier=FakeVerifier(None, "isn't in Ubuntu's archive"))  # fmt: skip
    assert not [f for f in first["findings"] if f["check"] == "pam.changes"]
    assert any(
        "1 PAM module file(s) couldn't be checked" in n and "swapped before the first check" in n
        and "isn't in Ubuntu's archive" in n
        for n in first["notes"]
    )  # fmt: skip


# --- #217: an owner change on an unchanged module ---------------------------------------------


def owner_swap(content, now, packages=None):
    """pam_permit.so unchanged since the baseline (`content`), its owner by the
    package records `now` (None: no owner recorded)."""
    before = dict(BEFORE, pam={**BEFORE["pam"], OTHER: {"sha256": content}},
                  owners={**BEFORE["owners"], OTHER: owner()})  # fmt: skip
    owners = {**AFTER["owners"]}
    if now is not None:
        owners[OTHER] = now
    after = dict(AFTER, pam={**AFTER["pam"], OTHER: {"sha256": content}}, owners=owners)
    if packages is not None:
        after["packages"] = packages
    return before, after


def test_an_owner_swap_doesn_t_hide_a_module_swapped_before_the_baseline():
    # The trojan (BAD) was there at the baseline; its dpkg list entry then moved to another
    # package, so it isn't held to libpam-modules' file. It is, as the baseline's.
    before, after = owner_swap(BAD, owner("evil-pam"))
    verifier = FakeVerifier({UNIX: {"sha256": BAD}, OTHER: {"sha256": GOOD}})
    found, results = pam_findings(before, after, verifier, raw=True)
    result = results["files"][OTHER]
    assert result["outcome"] == "differs" and result["package"] == "libpam-modules"
    assert result["owner_changed"] == {
        "baseline": {"package": "libpam-modules", "arch": "amd64"},
        "now": {"package": "evil-pam", "arch": "amd64"},
    }
    assert all(lookup.package == "libpam-modules" for lookup in verifier.asked)
    mine = [f for f in found if OTHER in f.summary]
    assert [(f.band, f.variant) for f in mine] == [("high", "differs")]  # one finding, not two
    assert "name evil-pam:amd64 as its owner, not libpam-modules:amd64" in mine[0].summary


@pytest.mark.parametrize(
    ("now", "words"),
    [
        (owner("evil-pam"), "evil-pam:amd64"),
        (owner("libpam-modules", arch="i386"), "libpam-modules:i386"),
        (owner(several=True), "more than one package"),
        (None, "no package"),
    ],
)
def test_an_owner_change_on_a_genuine_module_is_medium(now, words):
    before, after = owner_swap(GOOD, now)
    found = pam_findings(
        before, after, FakeVerifier({UNIX: {"sha256": BAD}, OTHER: {"sha256": GOOD}})
    )
    mine = [f for f in found if OTHER in f.summary]
    if now is None:  # no package lists it, in a complete list: that is high on its own
        assert ("high", "A PAM module that no package installed") in titles(mine)
        mine = [f for f in mine if f.variant == "owner_changed"]
    assert [(f.band, f.variant) for f in mine] == [("medium", "owner_changed")]
    assert mine[0].title == "A PAM module's owning package changed, its content didn't"
    assert f"name {words} as its owner" in mine[0].summary
    assert "it is the file in the baseline's owner libpam-modules" in mine[0].summary
    assert mine[0].new  # no earlier check had seen the owner change


def test_an_owner_change_that_can_t_be_checked_is_medium_and_says_why():
    # The baseline's owner was removed from the package list along with the swap.
    before, after = owner_swap(
        BAD, owner("evil-pam"), packages={"evil-pam amd64": {"version": "1.0"}}
    )
    found = pam_findings(before, after, FakeVerifier({OTHER: {"sha256": GOOD}}))
    mine = [f for f in found if OTHER in f.summary]
    assert [(f.band, f.variant) for f in mine] == [("medium", "owner_changed")]
    assert "exactly one installed version of the baseline's owning package" in mine[0].summary


def test_an_owner_change_after_the_module_was_reported_is_high():
    before, after = owner_swap(
        BAD, owner("evil-pam"), packages={"evil-pam amd64": {"version": "1.0"}}
    )
    baseline, current = snap(**before), snap(**after)
    diff = compare(baseline, current)
    verifier = FakeVerifier({OTHER: {"sha256": GOOD}})
    for earlier, high in (
        ({"outcome": "differs", "sha256": BAD}, True),
        ({"outcome": "absent", "sha256": BAD}, True),
        ({"outcome": "differs", "sha256": GOOD}, False),  # another file was reported
        ({"outcome": "matched", "sha256": BAD}, False),
    ):
        results = official.verify_pam(current, baseline, diff, verifier, "b0",
                                      reported={"files": {OTHER: earlier}})  # fmt: skip
        assert results["files"][OTHER].get("reported_before", False) is high
        mine = [f for f in pam_findings(before, after, official_override=results)
                if OTHER in f.summary]  # fmt: skip
        assert [(f.band, f.variant) for f in mine] == [
            ("high" if high else "medium", "owner_changed")
        ]
        assert ("an earlier check found it wasn't the file" in mine[0].summary) is high


def test_no_owner_change_no_mark_and_a_changed_module_stays_as_it_was():
    before, after = owner_swap(GOOD, owner())
    results = pam_findings(
        before, after, FakeVerifier({UNIX: {"sha256": BAD}, OTHER: {"sha256": GOOD}}), raw=True
    )[1]
    assert "owner_changed" not in results["files"][OTHER]
    # Changed content with another owner: not held to the baseline's owner, the high change.
    swapped = dict(AFTER, owners={UNIX: owner("evil-pam")})
    results = check(BEFORE, swapped, FakeVerifier({UNIX: {"sha256": BAD}}))["files"][UNIX]
    assert "owner_changed" not in results and "isn't the baseline's" in results["reason"]


def test_analyze_reports_an_owner_swap_after_the_baseline_s_own_report(home):
    # b1 (the baseline) shows the trojan; by b2 its owner record moved and the baseline's
    # package left the list, so nothing can be checked, but b1 had reported it.
    _, store, identity, config = home
    add_bundle(home, "b1", 0, pam_records(BAD, "1.5.3-5ubuntu5.6"))
    analyze(store, "web01", identity, config.recipients,
            verifier=FakeVerifier({UNIX: {"sha256": GOOD}}))  # fmt: skip
    swapped = host_records(
        extra=[
            rec("pam", "module_file", path=UNIX, sha256=BAD, size=len("1.5.3-5ubuntu5.6"),
                type="f"),
            rec("software", "package", manager="dpkg", name="evil-pam", version="1.0",
                arch="amd64"),
            rec("system_files", "pam_module_owner", path=UNIX, package="evil-pam", arch="amd64"),
            rec("system_files", "pam_owners_summary", complete=True, count=1),
        ]
    )  # fmt: skip
    add_bundle(home, "b2", 10, swapped)
    second = analyze(store, "web01", identity, config.recipients,
                     verifier=FakeVerifier({UNIX: {"sha256": GOOD}}))  # fmt: skip
    pam = [f for f in second["findings"] if f["check"] == "pam.changes"]
    assert [(f["band"], f["variant"]) for f in pam] == [("high", "owner_changed")]


# --- #217's reviews ---------------------------------------------------------------------------


@pytest.mark.parametrize("owners_complete", [False, None])
def test_an_owner_list_cut_short_or_not_collected_isn_t_an_owner_change(owners_complete):
    before, after = owner_swap(GOOD, None)
    current = snap(**after, owners_complete=bool(owners_complete))
    if owners_complete is None:
        current.live.pop("pam_owners")
    baseline = snap(**before)
    results = official.verify_pam(current, baseline, compare(baseline, current),
                                  FakeVerifier({OTHER: {"sha256": GOOD}}), "b0")  # fmt: skip
    result = results["files"][OTHER]
    assert "owner_changed" not in result and result["outcome"] == "not_checked"


def test_a_multi_arch_list_move_isn_t_an_owner_change():
    # dpkg's pkg.list became pkg:amd64.list: the owner gains an architecture, same package.
    before, after = owner_swap(GOOD, owner(arch=None))
    found, results = pam_findings(
        before, after, FakeVerifier({UNIX: {"sha256": BAD}, OTHER: {"sha256": GOOD}}), raw=True
    )
    assert "owner_changed" not in results["files"][OTHER]
    assert results["files"][OTHER]["outcome"] == "matched"
    assert not [f for f in found if OTHER in f.summary]
    # A changed module too: the same installed package, so held as the baseline's.
    after = dict(AFTER, owners={UNIX: owner(arch=None)})
    assert (
        check(BEFORE, after, FakeVerifier({UNIX: {"sha256": BAD}}))["files"][UNIX]["outcome"]
        == "matched"
    )


REPORTED = {"outcome": "differs", "sha256": BAD}


@pytest.mark.parametrize(
    "edit",
    [
        # The owner record left alone; the package list made unusable instead, or the
        # release forged: each makes the module "not checked".
        lambda a: a.update(packages={}),
        lambda a: a.update(packages={"libpam-modules amd64": {"version": "9:not-in-archive"}}),
        lambda a: a.update(os=("ubuntu", "22.04")),
        lambda a: a.update(packages_complete=False),
    ],
)
def test_a_reported_module_made_unchecked_stays_high(edit):
    before, after = owner_swap(BAD, owner())
    edit(after)
    baseline, current = snap(**before), snap(**after)
    diff = compare(baseline, current)
    verifier = FakeVerifier(None, "isn't in Ubuntu's archive")
    results = official.verify_pam(current, baseline, diff, verifier, "b0",
                                  reported={"files": {OTHER: REPORTED}})  # fmt: skip
    result = results["files"][OTHER]
    assert result["outcome"] == "not_checked" and result["reported_before"] is True
    mine = [f for f in pam_findings(before, after, official_override=results)
            if OTHER in f.summary]  # fmt: skip
    assert [(f.band, f.variant, f.new) for f in mine] == [("high", "differs", True)]
    assert "an earlier check found it wasn't the file in Ubuntu's package" in mine[0].summary
    # Nor is it counted as an unchecked module in the coverage notes: it is a finding.
    assert not official.summary(results)["unchanged_not_checked"]
    # The next check keeps it high (no longer new), until the file itself changes.
    again = official.verify_pam(current, baseline, diff, verifier, "b0", reported=results)
    assert again["files"][OTHER]["reported_before"] is True
    mine = [f for f in pam_findings(before, after, official_override=again)
            if OTHER in f.summary]  # fmt: skip
    assert [(f.band, f.new) for f in mine] == [("high", False)]
    replaced = {"files": {OTHER: dict(again["files"][OTHER], sha256=GOOD)}}
    fresh = official.verify_pam(current, baseline, diff, verifier, "b0", reported=replaced)
    assert "reported_before" not in fresh["files"][OTHER]


def test_an_owner_change_stays_high_and_is_new_only_once():
    before, after = owner_swap(
        BAD, owner("evil-pam"), packages={"evil-pam amd64": {"version": "1.0"}}
    )
    baseline, current = snap(**before), snap(**after)
    diff = compare(baseline, current)
    verifier = FakeVerifier({OTHER: {"sha256": GOOD}})
    first = official.verify_pam(current, baseline, diff, verifier, "b0",
                                reported={"files": {OTHER: REPORTED}})  # fmt: skip
    second = official.verify_pam(current, baseline, diff, verifier, "b0", reported=first)
    for results, new in ((first, True), (second, False)):
        mine = [f for f in pam_findings(before, after, official_override=results)
                if OTHER in f.summary]  # fmt: skip
        assert [(f.band, f.variant, f.new) for f in mine] == [("high", "owner_changed", new)]


# --- #223's third review: the mark can't be shed --------------------------------------------


def run(before, after, reported, verifier=None):
    baseline, current = snap(**before), snap(**after)
    verifier = verifier or FakeVerifier(None, "isn't in Ubuntu's archive")
    return official.verify_pam(current, baseline, compare(baseline, current), verifier, "b0",
                               reported=reported)  # fmt: skip


def test_a_check_without_the_module_doesn_t_shed_the_mark():
    before, after = owner_swap(BAD, owner())
    hidden = dict(after, pam=AFTER["pam"])  # the module left out of one collection
    between = run(before, hidden, {"files": {OTHER: REPORTED}})
    assert OTHER not in between["files"] and between["mismatched"][OTHER] == [BAD]
    back = run(before, after, between)
    assert back["files"][OTHER]["reported_before"] is True


def test_a_check_between_where_it_changed_doesn_t_shed_the_mark():
    # One check with only its inode changed (a "changed" module, same hash), then back.
    before, after = owner_swap(BAD, owner())
    moved = dict(after, pam={**after["pam"], OTHER: {"sha256": BAD, "inode": 9}})
    between = run(before, moved, {"files": {OTHER: REPORTED}})
    result = between["files"][OTHER]
    assert result["how"] == "changed" and result["reported_before"] is True
    mine = [f for f in pam_findings(before, moved, official_override=between)
            if OTHER in f.summary]  # fmt: skip
    assert [(f.band, f.variant) for f in mine] == [("high", "differs")]
    assert run(before, after, between)["files"][OTHER]["reported_before"] is True


def test_a_match_for_that_very_file_clears_the_mark():
    before, after = owner_swap(BAD, owner())
    found = run(before, after, {"files": {OTHER: REPORTED}},
                FakeVerifier({UNIX: {"sha256": BAD}, OTHER: {"sha256": BAD}}))  # fmt: skip
    assert "reported_before" not in found["files"][OTHER] and OTHER not in found["mismatched"]
    # Another file at the path (GOOD) never clears the trojan's mark.
    genuine = run(before, owner_swap(GOOD, owner())[1], {"files": {OTHER: REPORTED}},
                  FakeVerifier({UNIX: {"sha256": BAD}, OTHER: {"sha256": GOOD}}))  # fmt: skip
    assert genuine["mismatched"][OTHER] == [BAD]


def test_a_dangerous_mode_doesn_t_turn_an_owner_change_into_a_plain_change():
    before, after = owner_swap(GOOD, owner("evil-pam"))
    after["pam"] = {**after["pam"], OTHER: {"sha256": GOOD, "mode": "0666"}}
    found = pam_findings(
        before, after, FakeVerifier({UNIX: {"sha256": BAD}, OTHER: {"sha256": GOOD}})
    )
    mine = [f for f in found if OTHER in f.summary]
    assert [(f.band, f.variant) for f in mine] == [("high", "owner_changed")]
    assert "writable by others than root" in mine[0].summary


def test_the_marks_stay_bounded():
    keys = [f"{i:064x}" for i in range(official.MAX_MISMATCHED_PER_PATH)]
    before, after = owner_swap(BAD, owner())
    found = run(before, after, {"files": {}, "mismatched": {OTHER: keys}},
                FakeVerifier({UNIX: {"sha256": BAD}, OTHER: {"sha256": GOOD}}))  # fmt: skip
    assert len(found["mismatched"][OTHER]) == official.MAX_MISMATCHED_PER_PATH
    assert BAD in found["mismatched"][OTHER]


def test_analyze_looks_back_past_a_check_that_stored_no_results(home):
    _, store, identity, config = home
    add_bundle(home, "b1", 0, pam_records(BAD, "1.5.3-5ubuntu5.6"))
    analyze(store, "web01", identity, config.recipients,
            verifier=FakeVerifier({UNIX: {"sha256": GOOD}}))  # fmt: skip
    add_bundle(home, "b2", 10, pam_records(BAD, "1.5.3-5ubuntu5.6"))
    analyze(store, "web01", identity, config.recipients)  # verify off: nothing stored
    assert load_official(store, store.bundle("b2"), identity) is None
    add_bundle(home, "b3", 20, pam_records(BAD, "9:forged"))
    third = analyze(store, "web01", identity, config.recipients,
                    verifier=FakeVerifier(None, "isn't in Ubuntu's archive"))  # fmt: skip
    pam = [f for f in third["findings"] if f["check"] == "pam.changes"]
    assert [(f["band"], f["variant"]) for f in pam] == [("high", "differs")]


# --- Owner records forged before the baseline ---------------------------------------------


def claims_owner(*claims):
    first = claims[0]
    return dict(owner(*first), several=True,
                claims=[{"package": p, "arch": a} for p, a in claims])  # fmt: skip


class ByPackage(FakeVerifier):
    """Each package's own files."""

    def __init__(self, by_package):
        super().__init__()
        self.by_package = by_package

    def package(self, lookup):
        self.asked.append(lookup)
        files = self.by_package.get(lookup.package)
        if files is None:
            return Official(lookup, reason="not in the archive")
        return Official(lookup, dict(files), "https://archive.test/x.deb", "FPR")


TWO = {"libpam-modules amd64": {"version": "1.5.3-5ubuntu5.6"}, "other amd64": {"version": "2"}}


def first_check(owners, verifier, packages=TWO, content=BAD):
    current = snap(pam={UNIX: {"sha256": content}}, owners=owners, packages=packages)
    return official.verify_pam(current, None, None, verifier, "b1")["files"][UNIX]


def test_a_module_several_packages_list_is_checked_against_each():
    owners = {UNIX: claims_owner(("other", "amd64"), ("libpam-modules", "amd64"))}
    genuine = ByPackage({"libpam-modules": {UNIX: {"sha256": BAD}}, "other": {}})
    result = first_check(owners, genuine)
    assert result["outcome"] == "matched" and result["package"] == "libpam-modules"
    # A trojan: the real owner ships another file, the made-up one none.
    trojan = ByPackage({"libpam-modules": {UNIX: {"sha256": GOOD}}, "other": {}})
    assert first_check(owners, trojan)["outcome"] == "differs"
    # The real owner ships another file, the other can't be looked up: still differs.
    local = ByPackage({"libpam-modules": {UNIX: {"sha256": GOOD}}})
    assert first_check(owners, local)["outcome"] == "differs"
    # No package ships it, as every one says: absent; one not answering: not checked.
    assert (
        first_check(owners, ByPackage({"libpam-modules": {}, "other": {}}))["outcome"] == "absent"
    )
    result = first_check(owners, ByPackage({"libpam-modules": {}}))
    assert (
        result["outcome"] == "not_checked" and "none of them could be checked" in result["reason"]
    )
    # An older collector sent one name only: not checked, as before.
    assert first_check({UNIX: owner(several=True)}, genuine)["outcome"] == "not_checked"


def test_several_owners_are_held_to_those_the_baseline_listed():
    # At the baseline libpam-modules alone; later a second package that "ships" the trojan.
    before = dict(BEFORE, pam={UNIX: {"sha256": BAD}})
    after = dict(BEFORE, pam={UNIX: {"sha256": BAD, "size": 9}},
                 owners={UNIX: claims_owner(("libpam-modules", "amd64"), ("other", "amd64"))},
                 packages=TWO)  # fmt: skip
    verifier = ByPackage(
        {"libpam-modules": {UNIX: {"sha256": GOOD}}, "other": {UNIX: {"sha256": BAD}}}
    )
    result = check(before, after, verifier)["files"][UNIX]
    assert result["outcome"] == "differs"
    assert [lookup.package for lookup in verifier.asked] == ["libpam-modules"]


def test_snapshot_keeps_the_claims_and_the_cut(tmp_path):
    records = host_records(
        extra=[
            rec("system_files", "pam_module_owner", path=UNIX, package="a", several=True,
                claims=[{"package": "a"}, {"package": "b", "arch": "amd64"}, "junk", {"x": 1}]
                + [{"package": f"p{i}"} for i in range(20)]),
            rec("system_files", "pam_owners_summary", complete=False, count=1, cut="limit"),
        ]
    )  # fmt: skip
    from test_snapshot import snapshot_of_records

    found = snapshot_of_records(records, tmp_path).live["pam_owners"]
    assert found["owners"][UNIX]["claims"][:2] == [
        {"package": "a", "arch": None}, {"package": "b", "arch": "amd64"}
    ]  # fmt: skip
    assert len(found["owners"][UNIX]["claims"]) <= 8 and found["cut"] == "limit"


def owner_findings(pam, owners, complete=True, unowned=None, cut=None):
    from checker.checks import Context, run_checks
    from checker.snapshot import Section

    current = snap(pam=pam, owners=owners, owners_complete=complete)
    if cut:
        current.live["pam_owners"]["cut"] = cut
    current.sections["unowned_executables"] = Section(dict(unowned or {}))
    context = Context(host="h", bundle_id="b1", events=[], snapshot=current, baseline_id="b1")
    return [f for f in run_checks(context)[0] if f.check == "pam.changes"]


def test_a_module_no_package_lists_is_high_whatever_the_unowned_scan_sent():
    pam = {UNIX: {"sha256": BAD}, OTHER: {"sha256": GOOD}}
    found = owner_findings(pam, {UNIX: owner()})
    assert [(f.band, f.title, f.summary) for f in found] == [
        ("high", "A PAM module that no package installed", f"{OTHER}: no package lists it")
    ]
    # Can't say which modules no package lists; the incomplete list is said instead.
    assert [f.variant for f in owner_findings(pam, {UNIX: owner()}, complete=False)] == [
        "owners_unread"
    ]
    # Reported by the unowned scan: once, as before.
    found = owner_findings(pam, {UNIX: owner()}, unowned={OTHER: {}})
    assert len(found) == 1 and found[0].evidence == [{"item": ["unowned_executables", OTHER]}]


def test_an_owner_list_cut_at_its_limit_is_high():
    found = owner_findings({UNIX: {"sha256": BAD}}, {UNIX: owner()}, complete=False, cut="limit")
    assert [(f.band, f.variant) for f in found] == [("high", "owners_cut")]


def test_several_a_mismatch_is_asked_again_when_another_lookup_failed_here():
    owners = {UNIX: claims_owner(("libpam-modules", "amd64"), ("other", "amd64"))}

    class Down(ByPackage):
        def package(self, lookup):
            found = super().package(lookup)
            if lookup.package == "other":
                found.transient = True
            return found

    result = first_check(owners, Down({"libpam-modules": {UNIX: {"sha256": GOOD}}}))
    assert result["outcome"] == "differs" and result["transient"] is True


def test_an_unlisted_link_isn_t_reported_as_a_module_no_package_installed():
    # (#226: a link out of the module directories is its own medium finding.)
    pam = {UNIX: {"sha256": BAD}, OTHER: {"type": "l", "link_target": "/opt/agent/pam.so"}}
    found = owner_findings(pam, {UNIX: owner()})
    assert [(f.band, f.title) for f in found] == [
        ("medium", "A PAM module that is a link out of the module directories")
    ]
    inside = {UNIX: {"sha256": BAD}, OTHER: {"type": "l", "link_target": "pam_unix.so"}}
    assert owner_findings(inside, {UNIX: owner()}) == []


def test_owners_cut_needs_a_rule_that_names_it():
    from checker.whitelist import Match, matches

    cut = {"check": "pam.changes", "variant": "owners_cut", "entities": []}
    assert not matches(Match(check="pam.changes"), cut)


# --- #224's second round: what the records can't vouch for ---------------------------------


def unverified_findings(after_owner, verifier, packages=None):
    before, after = owner_swap(BAD, owner())
    after["owners"] = {**after["owners"], OTHER: after_owner}
    if packages is not None:
        after["packages"] = packages
    before["owners"] = {**before["owners"], OTHER: after_owner}
    found = pam_findings(before, after, verifier)
    return [f for f in found if OTHER in f.summary]


def test_a_module_credited_to_a_package_not_installed_is_medium():
    mine = unverified_findings(owner("ghost-pkg"), FakeVerifier({UNIX: {"sha256": BAD}}))
    assert [(f.band, f.variant) for f in mine] == [("medium", "owner_unverified")]
    assert "exactly one installed version" in mine[0].summary


def test_a_module_credited_to_a_package_not_in_the_distribution_is_medium():
    class Vendor(FakeVerifier):
        def package(self, lookup):
            if lookup.package == "duo-unix":
                return Official(lookup, reason="'duo-unix' isn't one of Ubuntu's packages",
                                unlisted="package")  # fmt: skip
            return super().package(lookup)

    packages = {**AFTER["packages"], "duo-unix amd64": {"version": "2.0.3"}}
    mine = unverified_findings(owner("duo-unix"), Vendor({UNIX: {"sha256": BAD}}), packages)
    assert [(f.band, f.variant) for f in mine] == [("medium", "owner_unverified")]
    # A lookup that failed on this side (no network) isn't one.
    mine = unverified_findings(owner(), FakeVerifier(None, "no network"))
    assert mine == []


def test_more_claimants_than_sent_is_high():
    claimed = dict(claims_owner(("a", "amd64"), ("b", "amd64")), claims_cut=True)
    mine = unverified_findings(claimed, FakeVerifier({UNIX: {"sha256": BAD}}))
    assert [(f.band, f.variant) for f in mine] == [("high", "owner_unverified")]


def test_an_odd_owner_record_is_a_module_no_package_installed_even_when_incomplete():
    pam = {UNIX: {"sha256": BAD}, OTHER: {"sha256": GOOD}}
    owners = {UNIX: owner(), OTHER: {"package": None, "arch": None, "several": False, "odd": True}}
    found = [f for f in owner_findings(pam, owners, complete=False) if f.variant is None]
    assert [(f.band, f.summary) for f in found] == [
        ("high", f"{OTHER}: its package records name it only with names dpkg and rpm never make")
    ]


def test_records_that_couldn_t_be_read_are_medium():
    from checker.checks import Context, run_checks

    current = snap(pam={UNIX: {"sha256": BAD}}, owners={UNIX: owner()}, owners_complete=False)
    current.live["pam_owners"]["problems"] = ["a package header couldn't be read"]
    context = Context(host="h", bundle_id="b1", events=[], snapshot=current, baseline_id="b1")
    found = [f for f in run_checks(context)[0] if f.check == "pam.changes"]
    assert [(f.band, f.variant) for f in found] == [("medium", "owners_unread")]


def test_snapshot_keeps_odd_owners_and_problems(tmp_path):
    from test_snapshot import snapshot_of_records

    records = host_records(
        extra=[
            rec("system_files", "pam_module_owner", path=UNIX, odd_owner=True),
            rec("system_files", "pam_owners_summary", complete=False, count=1,
                problems=["a package list couldn't be read whole: x.list"]),
        ]
    )  # fmt: skip
    found = snapshot_of_records(records, tmp_path).live["pam_owners"]
    assert found["owners"][UNIX]["odd"] is True and found["problems"]


# --- #224's third round -----------------------------------------------------------------------


def test_one_real_name_left_of_several_is_the_owner():
    owners = {UNIX: dict(owner(), several=True, claims=[{"package": "libpam-modules",
                                                         "arch": "amd64"}])}  # fmt: skip
    assert first_check(owners, FakeVerifier({UNIX: {"sha256": GOOD}}))["outcome"] == "differs"


def test_leaving_a_baseline_s_several_owners_for_another_is_an_owner_change():
    several = claims_owner(("libpam-modules", "amd64"), ("other", "amd64"))
    before = dict(BEFORE, pam={UNIX: {"sha256": BAD}}, owners={UNIX: several}, packages=TWO)
    after = dict(before, owners={UNIX: owner("third")})
    verifier = ByPackage({"libpam-modules": {UNIX: {"sha256": GOOD}}, "other": {}})
    result = check(before, after, verifier)["files"][UNIX]
    assert result["owner_changed"]["now"] == {"package": "third", "arch": "amd64"}
    assert result["outcome"] == "differs"  # held to the baseline's packages
    # Still one of the baseline's: no change.
    kept = dict(before, owners={UNIX: owner("other")})
    assert "owner_changed" not in check(before, kept, verifier)["files"][UNIX]


def test_unverified_modules_are_one_finding_per_package_banded_by_kind():
    paths = [f"/usr/lib/x86_64-linux-gnu/security/pam_{i}.so" for i in range(7)]
    before = dict(BEFORE, pam={p: {"sha256": BAD} for p in paths},
                  owners={p: owner("vendor") for p in paths})  # fmt: skip
    after = dict(before)

    class Answers(FakeVerifier):
        def __init__(self, kind):
            super().__init__()
            self.kind = kind

        def package(self, lookup):
            return Official(lookup, reason="not there", unlisted=self.kind)

    with_vendor = dict(after, packages={"vendor amd64": {"version": "1"}})
    with_vendor_before = dict(before, packages=with_vendor["packages"])
    found = pam_findings(with_vendor_before, with_vendor, Answers("package"))
    assert [(f.band, f.variant, len(f.entities)) for f in found] == [
        ("medium", "owner_unverified", 7)
    ]
    assert "and 2 more" in found[0].summary
    found = pam_findings(with_vendor_before, with_vendor, Answers("version"))
    assert [(f.band, f.variant) for f in found] == [("low", "version_unverified")]
    # The system as a whole not covered (a subscription, say): nothing new.
    assert pam_findings(with_vendor_before, with_vendor, Answers("")) == []
    # Nor are they counted again in the coverage note.
    baseline, current = snap(**with_vendor_before), snap(**with_vendor)
    results = official.verify_pam(current, baseline, compare(baseline, current),
                                  Answers("package"), "b0")  # fmt: skip
    assert not official.summary(results)["unchanged_not_checked"]


def test_owners_unread_says_why_or_that_it_wasn_t_said():
    found = owner_findings({UNIX: {"sha256": BAD}}, {UNIX: owner()}, complete=False)
    assert "didn't say why" in found[0].summary


# --- #224's fourth round ----------------------------------------------------------------------


def test_several_owners_swapped_for_others_are_an_owner_change():
    several = claims_owner(("libpam-modules", "amd64"), ("other", "amd64"))
    before = dict(BEFORE, pam={UNIX: {"sha256": BAD}}, owners={UNIX: several}, packages=TWO)
    after = dict(before, owners={UNIX: claims_owner(("x", "amd64"), ("y", "amd64"))})
    verifier = ByPackage({"libpam-modules": {UNIX: {"sha256": GOOD}}, "other": {}})
    result = check(before, after, verifier)["files"][UNIX]
    assert result["owner_changed"]["now"] == "several" and result["outcome"] == "differs"
    # A baseline from a collector that sent one name for several: held to that name.
    old = dict(before, owners={UNIX: owner(several=True)})
    result = check(old, after, verifier)["files"][UNIX]
    assert result["owner_changed"] and result["outcome"] == "differs"


@pytest.mark.parametrize("version", ["x" * 300, "1.0 OR 1=1", "1.0/../.."])
def test_an_odd_version_is_never_asked_about_and_is_low(version):
    after = dict(AFTER, packages={"libpam-modules amd64": {"version": version}})
    before, current = snap(**BEFORE), snap(**dict(after, pam=BEFORE["pam"]))
    verifier = FakeVerifier({UNIX: {"sha256": GOOD}})
    result = official.verify_pam(current, before, compare(before, current), verifier, "b0")[
        "files"
    ][UNIX]
    assert result["unverified"] == "version" and verifier.asked == []


@pytest.mark.parametrize(
    ("machine", "arch", "path", "marked"),
    [
        ("aarch64", "arm64", UNIX, False),  # the server's own: the whole server isn't covered
        ("x86_64", "i386", "/usr/lib/i386-linux-gnu/security/pam_unix.so", False),  # multilib
        ("x86_64", "i686", "/usr/lib/security/pam_unix.so", False),
        ("x86_64", "arm64", UNIX, True),  # not this server's: a sign
        ("x86_64", "i686", "/usr/lib64/security/pam_unix.so", True),
    ],
)
def test_an_architecture_not_covered_counts_only_when_it_isn_t_the_server_s(
    machine, arch, path, marked
):
    current = snap()
    current.sections["host"].items["kernel"] = {"machine": machine}
    assert bool(official._unverified(current, path, arch, "arch")) is marked


def test_a_package_list_not_collected_whole_is_a_finding():
    from checker.checks import Context, run_checks

    cases = (
        (["software: timeout"], ["software: timeout"], "low"),  # as at the baseline: slow
        (["software: timeout"], [], "medium"),  # new: could be brought on
        (["dpkg status past the limit"], ["dpkg status past the limit"], "medium"),
    )
    for gaps, earlier, band in cases:
        current = snap(pam={UNIX: {"sha256": BAD}}, owners={UNIX: owner()},
                       packages_complete=False)  # fmt: skip
        current.sections["packages"].gaps[:] = gaps
        baseline = snap(pam={UNIX: {"sha256": BAD}}, owners={UNIX: owner()},
                        packages_complete=not earlier)  # fmt: skip
        baseline.sections["packages"].gaps[:] = earlier
        results = official.verify_pam(current, None, None, FakeVerifier(None), "b1")
        assert results["files"][UNIX]["reason"] == "the package list wasn't collected whole"
        context = Context(host="h", bundle_id="b2", events=[], snapshot=current,
                          baseline_id="b1", baseline_snapshot=baseline,
                          official=results)  # fmt: skip
        found = [f for f in run_checks(context)[0] if f.variant == "packages_unread"]
        assert [f.band for f in found] == [band]


def test_owners_unread_is_low_for_honest_gaps():
    found = owner_findings({UNIX: {"sha256": BAD}}, {UNIX: owner()}, complete=False)
    assert found[0].band == "medium"
    from checker.checks import Context, run_checks

    current = snap(pam={UNIX: {"sha256": BAD}}, owners={UNIX: owner()}, owners_complete=False)
    current.live["pam_owners"]["problems"] = [
        "the package records couldn't be read in the time allowed"
    ]
    for earlier, band in (([], "medium"), (list(current.live["pam_owners"]["problems"]), "low")):
        baseline = snap(pam={UNIX: {"sha256": BAD}}, owners={UNIX: owner()},
                        owners_complete=False)  # fmt: skip
        baseline.live["pam_owners"]["problems"] = earlier
        context = Context(host="h", bundle_id="b2", events=[], snapshot=current,
                          baseline_id="b1", baseline_snapshot=baseline)  # fmt: skip
        found = [f for f in run_checks(context)[0] if f.variant == "owners_unread"]
        assert [f.band for f in found] == [band]
    # An older collector's words for "no package manager" are the same gap after an upgrade.
    current.live["pam_owners"]["problems"] = ["no dpkg, rpm or pacman records were found"]
    baseline.live["pam_owners"]["problems"] = ["no dpkg or rpm records were found"]
    context = Context(host="h", bundle_id="b2", events=[], snapshot=current,
                      baseline_id="b1", baseline_snapshot=baseline)  # fmt: skip
    found = [f for f in run_checks(context)[0] if f.variant == "owners_unread"]
    assert [f.band for f in found] == ["low"]


# --- Unhashed files and names without .so ---------------------------------------------------


def test_a_file_in_a_pam_directory_without_a_hash_is_reported():
    big = "/usr/lib/x86_64-linux-gnu/security/pam_big.so"
    pam = {
        UNIX: {"sha256": BAD, "type": "-"},
        big: {"type": "-", "size": 9_000_000, "hash_skipped": "larger than 8388608 bytes"},
        OTHER: {"type": "-", "hash_skipped": "time limit"},
        "/usr/lib/x86_64-linux-gnu/security/pam_filter": {"type": "d"},
        "/usr/lib/x86_64-linux-gnu/security/pam_link.so": {"type": "l", "link_target": "x"},
    }
    owners = {UNIX: owner(), big: owner(), OTHER: owner()}
    found = [f for f in owner_findings(pam, owners) if f.variant == "unhashed"]
    assert [(f.band, f.summary) for f in found] == [
        ("high", f"{big}: larger than 8388608 bytes (9000000 bytes)"),
        ("medium", f"{OTHER}: time limit"),
    ]


def test_a_changed_module_without_a_hash_is_reported_once():
    before = dict(BEFORE, pam={UNIX: {"type": "-", "size": 1, "hash_skipped": "refused"}})
    after = dict(AFTER, pam={UNIX: {"type": "-", "size": 2, "hash_skipped": "refused"}})
    found = pam_findings(before, after, FakeVerifier({UNIX: {"sha256": BAD}}))
    assert len([f for f in found if UNIX in f.summary]) == 1


def test_a_module_of_any_name_no_package_lists_is_high():
    planted = "/usr/lib/x86_64-linux-gnu/security/pam_x"
    filter_ = "/usr/lib/x86_64-linux-gnu/security/pam_filter/upperLOWER"
    pam = {UNIX: {"sha256": BAD}, planted: {"sha256": GOOD}, filter_: {"sha256": GOOD}}
    found = owner_findings(pam, {UNIX: owner(), filter_: owner()})
    assert [(f.band, f.summary) for f in found] == [("high", f"{planted}: no package lists it")]


def test_devices_and_cut_listings_in_pam_directories_are_reported():
    dev = "/usr/lib/x86_64-linux-gnu/security/pam_dev.so"
    pam = {UNIX: {"sha256": BAD, "type": "-"}, dev: {"type": "b", "device": [8, 1]}}
    from checker.checks import Context, run_checks

    current = snap(pam=pam, owners={UNIX: owner()})
    current.sections["pam"].gaps.append(
        "walk of /usr/lib/x86_64-linux-gnu/security: 3 directories not entered"
    )
    context = Context(host="h", bundle_id="b1", events=[], snapshot=current, baseline_id="b1")
    found = [f for f in run_checks(context)[0] if f.variant == "unhashed"]
    assert sorted((f.band, f.title) for f in found) == [
        ("high", "A device file in a PAM module directory"),
        ("medium", "A PAM module directory wasn't listed whole"),
    ]


def test_an_update_s_temporary_file_is_medium_and_a_plain_name_high():
    temp = "/usr/lib/x86_64-linux-gnu/security/pam_unix.so.dpkg-new"
    rpm_temp = "/usr/lib64/security/pam_unix.so;6a1f0c2b"
    pam = {UNIX: {"sha256": BAD}, temp: {"sha256": GOOD}, rpm_temp: {"sha256": GOOD}}
    found = owner_findings(pam, {UNIX: owner()})
    assert sorted((f.band, f.title) for f in found) == [
        ("medium", "A package manager's temporary file in a PAM module directory"),
        ("medium", "A package manager's temporary file in a PAM module directory"),
    ]
    # An executable without .so, reported by the unowned-files scan: high, as a .so is.
    plain = "/usr/lib/x86_64-linux-gnu/security/pam_x"
    found = owner_findings({UNIX: {"sha256": BAD}, plain: {"sha256": GOOD}}, {UNIX: owner()},
                           unowned={plain: {}})  # fmt: skip
    assert [(f.band, f.title) for f in found] == [
        ("high", "A PAM module that no package installed")
    ]


# --- #226: modules loaded from outside the module directories --------------------------------


def rules_findings(lines, elsewhere=None, pam=None, owners=None):
    from checker.checks import Context, run_checks
    from checker.snapshot import Section

    current = snap(pam=pam or {UNIX: {"sha256": BAD}}, owners=owners or {UNIX: owner()})
    current.sections["pam_rules"] = Section(
        {f"/etc/pam.d/sshd: {line}": {"path": "/etc/pam.d/sshd"} for line in lines}
    )
    if elsewhere:
        current.live["pam_dirs_elsewhere"] = elsewhere
    context = Context(host="h", bundle_id="b1", events=[], snapshot=current, baseline_id="b1")
    return [f for f in run_checks(context)[0] if f.check == "pam.changes"]


@pytest.mark.parametrize(
    ("line", "reported"),
    [
        ("auth required pam_unix.so", False),
        ("auth required /lib/x86_64-linux-gnu/security/pam_unix.so", False),
        ("auth required /usr/lib64/security/pam_filter/upperLOWER", False),
        ("auth required pam_filter/upperLOWER", False),
        ("auth required /tmp/.x/pam_unix.so", True),
        ("auth required ../../../../tmp/x.so", True),
        ("auth [success=1 default=ignore] /dev/shm/x.so", True),
        ("-session optional /opt/vendor/pam_v.so", True),
    ],
)
def test_a_line_naming_a_module_outside_the_module_directories_is_high(line, reported):
    found = [f for f in rules_findings([line]) if f.variant == "elsewhere"]
    assert [f.band for f in found] == (["high"] if reported else [])


def test_a_module_directory_that_leads_elsewhere_is_high():
    found = rules_findings([], elsewhere={"/usr/lib64/security": "/var/tmp/x"})
    assert [(f.band, f.summary) for f in found if f.variant == "elsewhere"] == [
        ("high", "/usr/lib64/security -> /var/tmp/x: the modules there aren't checked")
    ]


def test_a_temporary_name_a_line_loads_stays_high():
    temp = "/usr/lib/x86_64-linux-gnu/security/pam_unix.so.dpkg-new"
    pam = {UNIX: {"sha256": BAD}, temp: {"sha256": GOOD}}
    found = rules_findings(["auth required pam_unix.so.dpkg-new"], pam=pam)
    assert [(f.band, f.title) for f in found if temp in f.summary] == [
        ("high", "A PAM module that no package installed")
    ]


def test_snapshot_keeps_module_directories_elsewhere(tmp_path):
    from test_snapshot import snapshot_of_records

    records = host_records(
        extra=[rec("pam", "module_dir_elsewhere", path="/usr/lib64/security", target="/var/tmp/x")]
    )
    found = snapshot_of_records(records, tmp_path).live["pam_dirs_elsewhere"]
    assert found == {"/usr/lib64/security": "/var/tmp/x"}


@pytest.mark.parametrize(
    "line",
    [
        "auth [default=ignore]/tmp/x.so",  # the module right after "]"
        "auth [ok]/tmp/x.so foo] pam_permit.so",
        "auth [a=b\\] pam_unix.so c] /tmp/x.so",  # an escaped "]" doesn't end it
        "auth required /usr/lib/security/sub/../x.so",  # ".." after a link: can't tell
        "auth required /usr/lib64/foo/security/x.so",  # not a directory that is listed
        "@include ../../tmp/c",
        "auth include /tmp/c",
        "auth Include /tmp/c",  # control words are compared without case
        "auth substack ../x",
    ],
)
def test_lines_read_as_linux_pam_reads_them(line):
    found = [f for f in rules_findings([line]) if f.variant == "elsewhere"]
    assert [f.band for f in found] == ["high"], line


@pytest.mark.parametrize(
    "line",
    [
        "auth required //usr/lib64/security/pam_unix.so",
        "@include common-auth",
        "auth substack system-auth",
        "auth [success=1 default=ignore] pam_unix.so nullok",
        "auth required /lib/security/$ISA/pam_unix.so",
    ],
)
def test_ordinary_lines_raise_nothing(line):
    assert [f for f in rules_findings([line]) if f.variant == "elsewhere"] == []


def test_pam_conf_lines_have_a_service_first():
    from checker.checks import Context, run_checks
    from checker.snapshot import Section

    current = snap(pam={UNIX: {"sha256": BAD}}, owners={UNIX: owner()})
    current.sections["pam_rules"] = Section(
        {"/etc/pam.conf: sshd auth required /tmp/x.so": {"path": "/etc/pam.conf"},
         "/etc/pam.conf: sshd auth required pam_unix.so": {"path": "/etc/pam.conf"}}
    )  # fmt: skip
    context = Context(host="h", bundle_id="b1", events=[], snapshot=current, baseline_id="b1")
    found = [f for f in run_checks(context)[0] if f.variant == "elsewhere"]
    assert [f.summary.split(" (")[0] for f in found] == [
        "/etc/pam.conf: sshd auth required /tmp/x.so"
    ]


def test_continuations_as_linux_pam_joins_them():
    from checker.snapshot import pam_lines

    # A "#" ends the logical line before its backslash: the next line is a line of its own.
    assert pam_lines(["auth required pam_unix.so \\ # c", "auth required /tmp/x.so"]) == [
        "auth required pam_unix.so \\",
        "auth required /tmp/x.so",
    ]
    # A blank or comment-only line inside a continuation is skipped, the joining goes on.
    assert pam_lines(["auth required \\", "", "# note", "/tmp/x.so"]) == ["auth required /tmp/x.so"]
    assert pam_lines(["auth\trequired   pam_unix.so"]) == ["auth required pam_unix.so"]


def test_hosts_left_unfinished_go_first_the_rest_in_order():
    assert official.unfinished({"official_files": {"transient": 2, "starved": 2}})
    # Out of its own time only: not first, that's for hosts the run left out.
    assert not official.unfinished({"official_files": {"transient": 2, "starved": 0}})
    assert not official.unfinished({"official_files": {"transient": 0}})
    assert not official.unfinished({"official_files": None}) and not official.unfinished(None)
    left = {"c", "e"}
    order = official.unfinished_first(list("abcde"), left.__contains__)
    assert order == ["c", "e", "a", "b", "d"]


# --- Config and start-up files (#250) -----------------------------------------------------

CONF = "/etc/systemd/system.conf"


def config_snap(systemd, owners=None, version="252-67.el9", pam=None):
    sections = {
        "host": Section({"os": {"id": "rocky", "version_id": "9.9"}}),
        "systemd": Section(dict(systemd)),
        "pam": Section(dict(pam or {})),
        "packages": Section({"systemd x86_64": {"version": version, "manager": "rpm"}}),
    }
    live = {
        "system_files_summary": {"merged_dirs": {}},
        "pam_owners": {"complete": True, "owners": {}},
        "config_owners": {
            "complete": True,
            "owners": owners if owners is not None else {CONF: owner("systemd", "x86_64")},
        },
    }
    return Snapshot({"masking_version": 6, "full": True}, sections, live=live)


class VersionsVerifier:
    """Answers each version with its own files ({version: files})."""

    def __init__(self, by_version):
        self.by_version, self.asked = by_version, []

    def package(self, lookup: Lookup) -> Official:
        self.asked.append(lookup)
        files = self.by_version.get(lookup.version)
        if files is None:
            return Official(lookup, reason="not there")
        return Official(lookup, dict(files), "https://archive.test/x.rpm", "FPR")


def config_check(before, after, files):
    verifier = files if isinstance(files, VersionsVerifier) else FakeVerifier(files)
    result = official.verify_pam(after, before, compare(before, after), verifier, "b0")
    return result, verifier


def test_a_changed_config_file_is_checked_against_its_package_and_kept_apart():
    before = config_snap(
        {CONF: {"content_sha256": GOOD, "mode": "0644", "size": 9, "content_bytes": 9}}
    )
    after = config_snap(
        {CONF: {"content_sha256": BAD, "mode": "0644", "size": 9, "content_bytes": 9}},
        version="252-79.el9",
    )
    result, verifier = config_check(before, after, {CONF: {"sha256": BAD, "mode": "0644"}})
    assert result["files"] == {}  # never among the PAM modules the PAM checks read
    found = result["config_files"][CONF]
    assert found["outcome"] == "matched" and found["version"] == "252-79.el9"
    # Asked for the installed version, then the baseline's (was its copy the package's?).
    assert verifier.asked == [
        Lookup("rocky", "9.9", "systemd", "252-79.el9", "x86_64"),
        Lookup("rocky", "9.9", "systemd", "252-67.el9", "x86_64"),
    ]
    # Another content than the package's is not explained.
    result, _ = config_check(before, after, {CONF: {"sha256": GOOD, "mode": "0644"}})
    assert result["config_files"][CONF]["outcome"] == "differs"


def test_a_config_file_s_mode_has_to_be_its_package_s():
    # rc.local in #250: only its mode changed. The content matching isn't enough.
    rc = "/etc/rc.d/rc.local"
    owners = {rc: owner("systemd", "x86_64")}
    before = config_snap({}, owners)
    after = config_snap({}, owners, version="252-79.el9")
    before.sections["startup"] = Section({rc: {"sha256": GOOD, "mode": "0755"}})
    after.sections["startup"] = Section({rc: {"sha256": GOOD, "mode": "0644"}})
    result, _ = config_check(before, after, {rc: {"sha256": GOOD, "mode": "0644"}})
    assert result["config_files"][rc]["outcome"] == "matched"
    result, _ = config_check(before, after, {rc: {"sha256": GOOD, "mode": "0755"}})
    assert result["config_files"][rc]["outcome"] == "mode_differs"
    result, _ = config_check(before, after, {rc: {"sha256": GOOD}})  # no mode known
    assert result["config_files"][rc]["outcome"] == "matched"
    assert result["config_files"][rc]["mode_unknown"] is True


def test_which_config_files_are_checked():
    pam_conf = "/etc/pam.d/sshd"
    auth = "/etc/authselect/system-auth"
    mine = "/etc/systemd/system/app.service"
    owners = {
        CONF: owner("systemd", "x86_64"),
        pam_conf: owner("systemd", "x86_64"),
        auth: owner("systemd", "x86_64"),
    }
    before = config_snap(
        {CONF: {"content_sha256": GOOD, "size": 9, "content_bytes": 9, "mtime": "1"}},
        owners,
        pam={
            pam_conf: {"content_sha256": GOOD, "size": 9, "content_bytes": 9},
            auth: {"content_sha256": GOOD, "size": 9, "content_bytes": 9},
        },
    )
    after = config_snap(
        {
            CONF: {"content_sha256": GOOD, "size": 9, "content_bytes": 9, "mtime": "2"},
            mine: {"content_sha256": BAD, "size": 9, "content_bytes": 9},
        },
        owners,
        pam={
            pam_conf: {"content_sha256": BAD, "size": 9, "content_bytes": 9},
            auth: {"content_sha256": BAD, "size": 9, "content_bytes": 9},
        },
    )
    result, _ = config_check(before, after, {pam_conf: {"sha256": BAD, "mode": "0644"}})
    # A time alone isn't a change; a file no package owns isn't looked up; a package-owned
    # pam.d file is; authselect's generated files are checked as its output (P.5), and
    # here can't be (no authselect settings collected).
    assert set(result["config_files"]) == {pam_conf, auth}
    assert result["config_files"][pam_conf]["outcome"] == "matched"
    made = result["config_files"][auth]
    assert made["generated_by"] == "authselect" and made["outcome"] == "not_checked"


def test_a_config_file_is_held_to_the_baseline_s_owner_like_a_module():
    before = config_snap(
        {CONF: {"content_sha256": GOOD, "size": 9, "content_bytes": 9}},
        {CONF: owner("other", "x86_64")},
    )
    after = config_snap({CONF: {"content_sha256": BAD, "size": 9, "content_bytes": 9}})
    result, verifier = config_check(before, after, {CONF: {"sha256": BAD, "mode": "0644"}})
    assert result["config_files"][CONF]["outcome"] == "not_checked"
    assert verifier.asked == []


def test_a_text_hash_counts_only_when_it_covers_the_whole_file():
    # A file missing its last newline hashes, as text, like the package's file with one: the
    # bytes the hash covers then differ from the file's size. Masked text differs the same way.
    before = config_snap({CONF: {"content_sha256": GOOD, "size": 9, "content_bytes": 9}})
    short = config_snap({CONF: {"content_sha256": BAD, "size": 8, "content_bytes": 9}})
    result, verifier = config_check(before, short, {CONF: {"sha256": BAD, "mode": "0644"}})
    assert result["config_files"] == {} and verifier.asked == []
    # Masked text, whatever its length: not the file's.
    masked = config_snap(
        {CONF: {"content_sha256": BAD, "size": 9, "content_bytes": 9, "content_masked": True}}
    )
    result, _ = config_check(before, masked, {CONF: {"sha256": BAD, "mode": "0644"}})
    assert result["config_files"] == {}
    # The walk's hash and the text's disagreeing (masked, or swapped between reads): checked
    # by the walk's hash, so a mismatch still shows, but never matched on it.
    both = config_snap(
        {CONF: {"sha256": BAD, "content_sha256": GOOD, "size": 9, "content_bytes": 9}}
    )
    result, _ = config_check(before, both, {CONF: {"sha256": BAD, "mode": "0644"}})
    assert result["config_files"][CONF]["outcome"] == "not_checked"
    result, _ = config_check(before, both, {CONF: {"sha256": GOOD, "mode": "0644"}})
    assert result["config_files"][CONF]["outcome"] == "differs"


def test_a_config_file_given_another_owner_is_never_matched():
    # The package's bytes and mode put back, owned by the web server's account: a cron file
    # it can now write. Content and mode matching don't explain the owner's change.
    cron = "/etc/cron.d/0hourly"
    owners = {cron: owner("cronie", "x86_64")}
    before, after = config_snap({}, owners), config_snap({}, owners)
    for snap_, uid in ((before, 0), (after, 33)):
        snap_.sections["packages"] = Section(
            {"cronie x86_64": {"version": "1.5.7-1.el9", "manager": "rpm"}}
        )
        snap_.sections["cron"] = Section(
            {cron: {"sha256": GOOD, "mode": "0644", "uid": uid, "gid": uid, "inode": uid + 1}}
        )
    result, _ = config_check(before, after, {cron: {"sha256": GOOD, "mode": "0644"}})
    assert result["config_files"][cron]["outcome"] == "owner_differs"


def test_an_added_config_file_not_owned_by_root_is_never_matched():
    # No baseline to compare its owner with: a file owned by another account than root isn't
    # vouched for by its package's content, as for PAM modules.
    new = "/etc/cron.d/x"
    owners = {new: owner("systemd", "x86_64")}
    before, after = config_snap({}, owners), config_snap({}, owners)
    before.sections["cron"] = Section({})
    after.sections["cron"] = Section({new: {"sha256": GOOD, "mode": "0644", "uid": 33, "gid": 0}})
    result, _ = config_check(before, after, {new: {"sha256": GOOD, "mode": "0644"}})
    assert result["config_files"][new]["outcome"] == "owner_differs"
    after.sections["cron"] = Section({new: {"sha256": GOOD, "mode": "0644", "uid": 0, "gid": 0}})
    result, _ = config_check(before, after, {new: {"sha256": GOOD, "mode": "0644"}})
    assert result["config_files"][new]["outcome"] == "matched"


# --- P.4: the checks use the config files' results (#250) ----------------------------------

from checker.checks import Context, run_checks  # noqa: E402
from checker.checks.packaged import own_when_first_read  # noqa: E402


def config_findings(before, after, files=None, results=None):
    diff = compare(before, after)
    if results is None:
        verifier = files if isinstance(files, VersionsVerifier) else FakeVerifier(files)
        results = official.verify_pam(after, before, diff, verifier, "b0")
    context = Context(
        host="web01",
        bundle_id="b2",
        events=[],
        snapshot=after,
        baseline_id="b0",
        since_baseline=diff,
        baseline_snapshot=before,
        official=results,
    )
    found, ran = run_checks(context)
    assert not [r for r in ran if r["status"].startswith("failed")], ran
    return found


def item(digest):
    return {
        "content_sha256": digest,
        "mode": "0644",
        "size": 9,
        "content_bytes": 9,
        "uid": 0,
        "gid": 0,
    }


def test_a_systemd_file_its_package_explains_is_one_low_update():
    before = config_snap({CONF: item(GOOD)})
    after = config_snap({CONF: item(BAD)}, version="252-79.el9")
    both = VersionsVerifier(
        {
            "252-67.el9": {CONF: {"sha256": GOOD, "mode": "0644"}},
            "252-79.el9": {CONF: {"sha256": BAD, "mode": "0644"}},
        }
    )
    found = config_findings(before, after, both)
    mine = [f for f in found if f.check == "persistence.changes"]
    assert [(f.band, f.variant) for f in mine] == [("low", "package_update")]
    assert (
        mine[0].title
        == "Cron, systemd, start-up and hook files updated by Rocky Linux's own packages"
    )
    assert "systemd 252-67.el9 -> 252-79.el9" in mine[0].summary
    # Not the package's file: the medium finding stays as it was.
    found = config_findings(before, after, {CONF: {"sha256": GOOD, "mode": "0644"}})
    mine = [f for f in found if f.check == "persistence.changes"]
    assert [(f.band, f.title) for f in mine] == [("medium", "A systemd file changed")]


def test_a_downgrade_or_an_unknown_version_isn_t_explained():
    before = config_snap({CONF: item(GOOD)}, version="252-79.el9")
    after = config_snap({CONF: item(BAD)}, version="252-67.el9")  # moved back
    found = config_findings(before, after, {CONF: {"sha256": BAD, "mode": "0644"}})
    assert [f.band for f in found if f.check == "persistence.changes"] == ["medium"]


def test_a_vendor_package_s_file_keeps_its_band_and_says_why():
    pam_file = "/etc/pam.d/postgresql"
    owners = {pam_file: owner("postgresql17-server", "x86_64")}
    results = {
        "files": {},
        "config_files": {
            pam_file: {
                "outcome": "not_checked",
                "how": "added",
                "sha256": BAD,
                "unverified": "package",
                "package": "postgresql17-server",
            }
        },
    }

    stack = "/etc/pam.d/password-auth"
    stack_lines = {f"{stack}: auth required pam_unix.so": {"path": stack}}

    def found(*lines, name=pam_file, stacks=stack_lines, result=None):
        before = config_snap({}, owners, pam={stack: item(GOOD)})
        after = config_snap({}, owners, pam={stack: item(GOOD), name: item(BAD)})
        after.sections["pam_rules"] = Section(
            {**stacks, **{f"{name}: {line}": {"path": name} for line in lines}})  # fmt: skip
        before.sections["pam_rules"] = Section(dict(stacks))
        given = results if result is None else result
        return [f for f in config_findings(before, after, results=given)
                if f.check == "pam.changes"]  # fmt: skip

    # A line that does more than include the system's stack: high, and why it wasn't checked.
    lines = found("auth include password-auth", "auth sufficient pam_permit.so")
    assert {f.band for f in lines} == {"high"} and len(lines) == 2
    assert all("isn't the distribution's: not checked" in f.summary for f in lines)
    # Only the system's own stacks (PGDG's file, John 2026-11-29): one medium for the file.
    [whole] = found("auth include password-auth", "account include password-auth",
                    "session include password-auth")  # fmt: skip
    assert (whole.band, whole.variant) == ("medium", "include_only")
    assert "3 line(s)" in whole.summary and "isn't the distribution's" in whole.summary
    # A stack with no file in /etc/pam.d: Linux-PAM would read it from /usr/lib/pam.d, which
    # isn't collected. Each line keeps its high.
    lines = found("auth include password-auth", stacks={})
    assert [f.band for f in lines] == ["high"]
    # /etc/pam.d/other, which every service without its own file takes: never one medium.
    other = {"files": {}, "config_files": {}}
    lines = found("auth include password-auth", name="/etc/pam.d/other", result=other)
    assert lines and not any(f.variant == "include_only" for f in lines)


@pytest.mark.parametrize("line, only", [
    ("auth include password-auth", True),
    ("session substack system-auth", True),
    ("-session include system-auth", True),
    ("@include common-auth", True),
    ("auth include /etc/pam.d/backdoor", False),
    ("auth include password-auth extra", False),
    ("auth sufficient pam_permit.so", False),
    ("auth [success=done] include password-auth", False),
    ("@include common-auth-backdoor", False),
    ("@includecommon-auth", False),
])  # fmt: skip
def test_which_lines_only_include_a_stock_stack(line, only):
    from checker.checks.accounts import includes_only_a_stock_stack

    assert includes_only_a_stock_stack(f"/etc/pam.d/postgresql: {line}") is only
    assert not includes_only_a_stock_stack(f"/etc/pam.conf: {line}")


def test_a_pam_file_that_was_there_isnt_new_even_if_its_lines_include_only():
    # Lines replaced in an existing file: not a new file, each line its own high.
    pam_file = "/etc/pam.d/su"
    owners = {pam_file: owner("util-linux", "x86_64")}
    before = config_snap({}, owners, pam={pam_file: item(GOOD)})
    after = config_snap({}, owners, pam={pam_file: item(BAD)})
    before.sections["pam_rules"] = Section(
        {f"{pam_file}: auth required pam_wheel.so use_uid": {"path": pam_file}})  # fmt: skip
    after.sections["pam_rules"] = Section(
        {f"{pam_file}: auth include system-auth": {"path": pam_file}})  # fmt: skip
    pam = [f for f in config_findings(before, after) if f.check == "pam.changes"]
    assert not any(f.variant == "include_only" for f in pam)
    assert any(f.band == "high" and "added" in f.title for f in pam)


def test_a_pam_d_file_its_package_explains_lowers_its_lines():
    pam_file = "/etc/pam.d/sshd"
    owners = {pam_file: owner("openssh-server", "x86_64")}
    before = config_snap({}, owners, pam={pam_file: item(GOOD)})
    after = config_snap({}, owners, pam={pam_file: item(BAD)})
    for s, ver in ((before, "8.7p1-1.el9"), (after, "8.7p1-2.el9")):
        s.sections["packages"] = Section(
            {"openssh-server x86_64": {"version": ver, "manager": "rpm"}}
        )
    before.sections["pam_rules"] = Section({})
    after.sections["pam_rules"] = Section(
        {
            f"{pam_file}: auth substack password-auth": {"path": pam_file},
            f"{pam_file}: session optional pam_exec.so /usr/bin/x": {"path": pam_file},
        }
    )
    both = VersionsVerifier(
        {
            "8.7p1-1.el9": {pam_file: {"sha256": GOOD, "mode": "0644"}},
            "8.7p1-2.el9": {pam_file: {"sha256": BAD, "mode": "0644"}},
        }
    )
    found = config_findings(before, after, both)
    mine = sorted((f.band, f.title) for f in found if f.check == "pam.changes")
    # The package's own lines are one low update; a line that runs a program stays.
    assert ("low", "PAM configuration files updated by Rocky Linux's own packages") in mine
    assert ("high", "A PAM line was added that runs a program (pam_exec)") in mine
    assert not [t for b, t in mine if t == "A PAM line was added"]


def test_a_network_file_its_package_explains_is_one_low_update():
    hosts = "/etc/hosts"
    owners = {hosts: owner("setup", "noarch")}
    before, after = config_snap({}, owners), config_snap({}, owners)
    for s, ver, digest in ((before, "2.13.7-9.el9", GOOD), (after, "2.13.7-10.el9", BAD)):
        s.sections["packages"] = Section({"setup noarch": {"version": ver, "manager": "rpm"}})
        s.sections["network_files"] = Section({hosts: item(digest)})
    both = VersionsVerifier(
        {
            "2.13.7-9.el9": {hosts: {"sha256": GOOD, "mode": "0644"}},
            "2.13.7-10.el9": {hosts: {"sha256": BAD, "mode": "0644"}},
        }
    )
    found = config_findings(before, after, both)
    mine = [(f.band, f.variant) for f in found if f.check == "net.config"]
    assert mine == [("low", "package_update")]


def test_undoing_an_operator_s_edit_isn_t_an_update():
    # #261's review: an operator added pam_faillock to sshd's file; an intruder puts the vendor
    # file back. The file is the package's now, but the baseline's copy wasn't: the change
    # undid hardening, and its removed line stays high.
    pam_file = "/etc/pam.d/sshd"
    owners = {pam_file: owner("openssh-server", "x86_64")}
    before = config_snap({}, owners, pam={pam_file: item(GOOD)})
    after = config_snap({}, owners, pam={pam_file: item(BAD)})
    for s_, ver in ((before, "8.7p1-1.el9"), (after, "8.7p1-2.el9")):
        s_.sections["packages"] = Section(
            {"openssh-server x86_64": {"version": ver, "manager": "rpm"}}
        )
    before.sections["pam_rules"] = Section(
        {f"{pam_file}: auth required pam_faillock.so preauth": {"path": pam_file}}
    )
    after.sections["pam_rules"] = Section({})
    vendor_only = VersionsVerifier(
        {
            "8.7p1-1.el9": {pam_file: {"sha256": "c" * 64, "mode": "0644"}},
            "8.7p1-2.el9": {pam_file: {"sha256": BAD, "mode": "0644"}},
        }
    )
    found = config_findings(before, after, vendor_only)
    mine = [(f.band, f.title) for f in found if f.check == "pam.changes"]
    assert ("high", "A PAM line was removed") in mine
    assert not [t for _, t in mine if "updated by" in t]
    # Even at the same version (only an edit could have made the baseline's copy differ).
    same = config_snap({}, owners, pam={pam_file: item(BAD)})
    same.sections["packages"] = before.sections["packages"]
    same.sections["pam_rules"] = Section({})
    found = config_findings(before, same, {pam_file: {"sha256": BAD, "mode": "0644"}})
    assert ("high", "A PAM line was removed") in [
        (f.band, f.title) for f in found if f.check == "pam.changes"
    ]


def test_a_file_from_a_package_new_since_the_baseline_is_one_medium_finding():
    # #261's review: the install is the server's own record, so forgeable; the file a genuine
    # package ships may run what the intruder put elsewhere. Not an update: one medium.
    cron = "/etc/cron.d/sysstat"
    owners = {cron: owner("sysstat", "x86_64")}
    before, after = config_snap({}, owners), config_snap({}, owners)
    before.sections["cron"] = Section({})
    after.sections["cron"] = Section({cron: {"sha256": GOOD, "mode": "0644", "uid": 0, "gid": 0}})
    after.sections["packages"] = Section(
        {"sysstat x86_64": {"version": "12.5.4-9.el9", "manager": "rpm"}}
    )
    before.sections["packages"] = Section({}, complete=True)
    found = config_findings(before, after, {cron: {"sha256": GOOD, "mode": "0644"}})
    mine = [(f.band, f.variant) for f in found if f.check == "persistence.changes"]
    assert mine == [("medium", "package_new")]


def test_versions_that_can_t_be_ordered_aren_t_an_update():
    result = {
        "outcome": "matched",
        "older_than_baseline": False,
        "older_than_seen": None,
        "baseline_was_package": True,
    }
    from checker.checks.packaged import explains

    assert not explains(result, "changed")
    assert explains(dict(result, older_than_seen=False), "changed")


def test_the_grouped_finding_never_joins_other_findings_into_a_group():
    from checker.scoring import score

    def f(check, band, path, variant=None, ratio=None):
        return {
            "check": check,
            "band": band,
            "category": "compromise indicator",
            "entities": [f"path:{p}" for p in ([path] if isinstance(path, str) else path)],
            "variant": variant,
            "ratio": ratio,
            "title": check,
            "summary": "",
        }

    a, b = "/etc/systemd/system/a.service", "/etc/cron.d/b"
    two = [f("files.backdated", "high", a), f("files.unowned", "high", b)]
    grouped = two + [f("persistence.changes", "low", [a, b], "package_update")]
    assert score(grouped, 0.02)["probability"] >= score(two, 0.02)["probability"]


def test_putting_back_a_file_the_operator_deleted_isn_t_an_update():
    # #261's verification review: the operator deleted a vendor cron file to turn it off; an
    # intruder restores the signed file. The package at the baseline's version shipped it, so
    # its coming back isn't the update's doing.
    cron = "/etc/cron.d/0hourly"
    owners = {cron: owner("cronie", "x86_64")}
    before, after = config_snap({}, owners), config_snap({}, owners)
    for s_, ver in ((before, "1.5.7-1.el9"), (after, "1.5.7-2.el9")):
        s_.sections["packages"] = Section({"cronie x86_64": {"version": ver, "manager": "rpm"}})
    before.sections["cron"] = Section({})
    after.sections["cron"] = Section({cron: {"sha256": GOOD, "mode": "0644", "uid": 0, "gid": 0}})
    shipped_then = VersionsVerifier(
        {
            "1.5.7-1.el9": {cron: {"sha256": GOOD, "mode": "0644"}},
            "1.5.7-2.el9": {cron: {"sha256": GOOD, "mode": "0644"}},
        }
    )
    found = config_findings(before, after, shipped_then)
    assert [(f.band, f.title) for f in found if f.check == "persistence.changes"] == [
        ("medium", "A new cron file")
    ]
    # A file the update itself brought (the baseline's version had none there) is one.
    new_in_update = VersionsVerifier(
        {"1.5.7-1.el9": {}, "1.5.7-2.el9": {cron: {"sha256": GOOD, "mode": "0644"}}}
    )
    found = config_findings(before, after, new_in_update)
    assert [(f.band, f.variant) for f in found if f.check == "persistence.changes"] == [
        ("low", "package_update")
    ]


def test_a_baseline_lookup_that_failed_here_is_asked_again():
    before = config_snap({CONF: item(GOOD)})
    after = config_snap({CONF: item(BAD)}, version="252-79.el9")

    class Flaky(VersionsVerifier):
        def package(self, lookup):
            if lookup.version == "252-67.el9":
                self.asked.append(lookup)
                return Official(lookup, reason="timed out", transient=True)
            return super().package(lookup)

    verifier = Flaky({"252-79.el9": {CONF: {"sha256": BAD, "mode": "0644"}}})
    result, _ = config_check(before, after, verifier)
    found = result["config_files"][CONF]
    assert found["outcome"] == "matched" and found["baseline_was_package"] is None
    assert found["transient"] is True
    assert not official.stored_is_current(result, "b0", retrying=True)


def test_a_change_of_authselect_s_features_is_its_own_finding():
    # #250 P.2b: the generated PAM files are judged by the baseline's features, so a change
    # of features (faillock turned off) is reported in its own right.
    def with_config(features, profile="sssd"):
        snap_ = config_snap({})
        snap_.sections["authselect"] = Section(
            {
                "config": {
                    "path": "/etc/authselect/authselect.conf",
                    "profile": profile,
                    "features": features,
                }
            }
        )
        return snap_

    found = config_findings(
        with_config(["with-faillock", "with-mdns4"]),
        with_config(["with-mdns4"]),
        results={"files": {}},
    )
    [one] = [f for f in found if f.variant == "authselect_config"]
    assert one.band == "medium" and one.summary.endswith("features removed: with-faillock")
    found = config_findings(
        with_config(["with-mdns4"]), with_config(["with-mdns4"]), results={"files": {}}
    )
    assert not [f for f in found if f.variant == "authselect_config"]


def test_no_authselect_finding_against_an_older_collector_s_baseline():
    before = config_snap({})
    before.sections["authselect"] = Section(
        {}, complete=False, gaps=["authselect.conf wasn't looked for (an older collector)"]
    )
    after = config_snap({})
    after.sections["authselect"] = Section(
        {"config": {"path": "/etc/authselect/authselect.conf", "profile": "sssd", "features": []}}
    )
    found = config_findings(before, after, results={"files": {}})
    assert not [f for f in found if f.variant == "authselect_config"]


def test_a_new_include_only_file_its_package_explains_keeps_the_package_s_verdict():
    # An update adds /etc/pam.d/sshd, the signed package's own file, of only an include: the
    # package's low update, not include_only's medium (#284's review).
    pam_file, stack = "/etc/pam.d/sshd", "/etc/pam.d/password-auth"
    owners = {pam_file: owner("openssh-server", "x86_64")}
    before = config_snap({}, owners, pam={stack: item(GOOD)})
    after = config_snap({}, owners, pam={stack: item(GOOD), pam_file: item(BAD)})
    for s, ver in ((before, "8.7p1-1.el9"), (after, "8.7p1-2.el9")):
        s.sections["packages"] = Section(
            {"openssh-server x86_64": {"version": ver, "manager": "rpm"}}
        )
    stack_lines = {f"{stack}: auth required pam_unix.so": {"path": stack}}
    before.sections["pam_rules"] = Section(dict(stack_lines))
    after.sections["pam_rules"] = Section(
        {**stack_lines, f"{pam_file}: auth substack password-auth": {"path": pam_file}}
    )
    both = VersionsVerifier(
        {"8.7p1-1.el9": {}, "8.7p1-2.el9": {pam_file: {"sha256": BAD, "mode": "0644"}}}
    )
    found = [f for f in config_findings(before, after, both) if f.check == "pam.changes"]
    assert not any(f.variant == "include_only" for f in found)
    assert not any(f.band == "high" for f in found), [(f.band, f.title) for f in found]


def test_a_stack_linked_into_authselect_counts_as_here():
    # Rocky: /etc/pam.d/password-auth leads to /etc/authselect/password-auth, whose lines are
    # kept under that file.
    pam_file, stack = "/etc/pam.d/postgresql", "/etc/pam.d/password-auth"
    real = "/etc/authselect/password-auth"
    owners = {pam_file: owner("postgresql17-server", "x86_64")}
    link = dict(item(GOOD), type="l", link_target=real, resolved=real)
    before = config_snap({}, owners, pam={stack: link})
    after = config_snap({}, owners, pam={stack: link, pam_file: item(BAD)})
    lines = {f"{real}: auth required pam_unix.so": {"path": real}}
    before.sections["pam_rules"] = Section(dict(lines))
    after.sections["pam_rules"] = Section(
        {**lines, f"{pam_file}: auth include password-auth": {"path": pam_file}}
    )
    results = {"files": {}, "config_files": {pam_file: {
        "outcome": "not_checked", "how": "added", "sha256": BAD, "unverified": "package",
        "package": "postgresql17-server"}}}  # fmt: skip
    found = [f for f in config_findings(before, after, results=results)
             if f.check == "pam.changes" and f.variant == "include_only"]  # fmt: skip
    assert [f.band for f in found] == ["medium"]


def _vendor_case(before_files, after_files, before_lines, after_lines, looked_before=True):
    """PAM files ({path: digest}) and lines ({path: [line]}) at the baseline and now; the
    baseline's collector looked in the vendor folders too unless `looked_before` is False."""
    dirs = ["/etc/pam.d", "/usr/lib/pam.d", "/usr/etc/pam.d"]
    before = config_snap({}, {}, pam={p: item(d) for p, d in before_files.items()})
    after = config_snap({}, {}, pam={p: item(d) for p, d in after_files.items()})
    for snapshot, lines in ((before, before_lines), (after, after_lines)):
        snapshot.sections["pam_rules"] = Section(
            {f"{p}: {line}": {"path": p} for p, ls in lines.items() for line in ls})  # fmt: skip
    if looked_before:
        before.live["pam_dirs"] = list(dirs)
    after.live["pam_dirs"] = list(dirs)
    return [f for f in config_findings(before, after) if f.check == "pam.changes"]


def test_a_vendor_folder_first_looked_at_is_named_not_added():
    vendor = "/usr/lib/pam.d/systemd-user"
    found = _vendor_case({}, {vendor: GOOD}, {}, {vendor: ["account include system-auth"]},
                         looked_before=False)  # fmt: skip
    assert [(f.band, f.variant) for f in found] == [("info", "first_look")]
    assert vendor in found[0].summary


def test_a_vendor_pam_file_added_since_the_baseline_is_judged_as_etc_pam_d_s():
    vendor = "/usr/lib/pam.d/systemd-user"
    found = _vendor_case({}, {vendor: GOOD}, {}, {vendor: ["auth sufficient pam_permit.so"]})
    assert [f.band for f in found] == ["high"]


def test_a_new_etc_file_over_a_vendor_one_isnt_include_only():
    # It replaces the service's vendor rules (pam_rootok, say) with the usual logins.
    etc, vendor = "/etc/pam.d/systemd-run0", "/usr/lib/pam.d/systemd-run0"
    stack = "/etc/pam.d/system-auth"
    stack_lines = ["auth required pam_unix.so"]
    found = _vendor_case(
        {vendor: GOOD, stack: GOOD}, {vendor: GOOD, stack: GOOD, etc: BAD},
        {vendor: ["auth required pam_rootok.so"], stack: stack_lines},
        {vendor: ["auth required pam_rootok.so"], stack: stack_lines,
         etc: ["auth include system-auth"]},
    )  # fmt: skip
    assert not any(f.variant == "include_only" for f in found)
    assert any(f.band == "high" for f in found)


def test_a_stack_in_the_vendor_folder_counts_as_where_pam_reads_it():
    etc, stack = "/etc/pam.d/postgresql", "/usr/lib/pam.d/system-auth"
    stack_lines = ["auth required pam_unix.so"]
    found = _vendor_case(
        {stack: GOOD}, {stack: GOOD, etc: BAD},
        {stack: stack_lines}, {stack: stack_lines, etc: ["auth include system-auth"]},
    )  # fmt: skip
    assert [(f.band, f.variant) for f in found] == [("medium", "include_only")]


def test_a_vendor_pam_file_an_update_adds_is_checked_against_its_package():
    vendor = "/usr/lib/pam.d/systemd-user"
    owners = {vendor: owner("systemd", "x86_64")}
    before = config_snap({}, owners, pam={})
    after = config_snap({}, owners, pam={vendor: item(BAD)})
    for s, ver in ((before, "252-46.el9"), (after, "252-47.el9")):
        s.sections["packages"] = Section({"systemd x86_64": {"version": ver, "manager": "rpm"}})
        s.live["pam_dirs"] = ["/etc/pam.d", "/usr/lib/pam.d", "/usr/etc/pam.d"]
    before.sections["pam_rules"] = Section({})
    after.sections["pam_rules"] = Section(
        {f"{vendor}: account include system-auth": {"path": vendor}}
    )
    both = VersionsVerifier(
        {"252-46.el9": {}, "252-47.el9": {vendor: {"sha256": BAD, "mode": "0644"}}}
    )
    found = [f for f in config_findings(before, after, both) if f.check == "pam.changes"]
    assert not any(f.band == "high" for f in found), [(f.band, f.title) for f in found]
    assert any(f.band == "low" for f in found)


def _pam_snap(files, lines, dirs=("/etc/pam.d", "/usr/lib/pam.d", "/usr/etc/pam.d")):
    """A snapshot with PAM files ({path: item}) and lines ({path: [line]}); `dirs` the PAM
    folders its collector looked in (None: a collector before snapshot 24)."""
    snapshot = config_snap({}, {}, pam=dict(files))
    snapshot.sections["pam_rules"] = Section(
        {f"{p}: {line}": {"path": p} for p, ls in lines.items() for line in ls})  # fmt: skip
    if dirs is not None:
        snapshot.live["pam_dirs"] = list(dirs)
    return snapshot


def test_lines_an_older_baseline_compared_are_still_compared():
    # An older collector read /usr/lib/pam.d/login through /etc/pam.d's link to it: a line
    # added there since is a high, not hidden in the first-look list (#285's review).
    login = "/usr/lib/pam.d/login"
    link = {"/etc/pam.d/login": dict(item(GOOD), type="l", link_target=login, resolved=login)}
    before = _pam_snap({**link, login: item(GOOD)}, {login: ["auth required pam_unix.so"]},
                       dirs=None)  # fmt: skip
    after = _pam_snap(
        {**link, login: item(BAD)},
        {login: ["auth required pam_unix.so", "auth sufficient pam_permit.so"]},
    )
    diff = compare(before, after)
    assert f"{login}: auth sufficient pam_permit.so" in diff["pam_rules"]["added"]
    assert login not in (diff["pam_rules"].get("first_looked") or [])
    found = [f for f in config_findings(before, after) if f.check == "pam.changes"]
    assert any(f.band == "high" and "pam_permit" in f.summary for f in found)


def test_a_folder_no_longer_looked_at_says_so():
    vendor = "/usr/lib/pam.d/systemd-user"
    before = _pam_snap({vendor: item(GOOD)}, {vendor: ["account include system-auth"]})
    after = _pam_snap({}, {}, dirs=None)  # a collector rolled back
    found = [f for f in config_findings(before, after) if f.check == "pam.changes"]
    assert [(f.band, f.variant) for f in found] == [("info", "first_look")]
    assert "no longer looked at" in found[0].title


def test_while_the_baseline_is_older_the_vendor_folders_are_a_coverage_gap():
    # No stand-in baseline (John, 2026-11-29): the files are listed, and the gap says why.
    from checker.checks import Context, run_checks

    vendor = "/usr/lib/pam.d/sshd"
    baseline = _pam_snap({}, {}, dirs=None)
    now = _pam_snap({vendor: item(BAD)}, {vendor: ["auth sufficient pam_permit.so"]})
    context = Context(
        host="web01", bundle_id="b2", events=[], snapshot=now, baseline_id="b0",
        since_baseline=compare(baseline, now), baseline_snapshot=baseline,
        official={"files": {}, "config_files": {}},
    )  # fmt: skip
    found, _ = run_checks(context)
    assert [(f.band, f.variant) for f in found if f.check == "pam.changes"] == [
        ("info", "first_look")]  # fmt: skip
    assert any("aren't compared until a new baseline" in gap for gap in context.gaps)


def test_a_vendor_link_to_a_file_an_etc_link_reaches_doesnt_hide_it():
    # /etc/pam.d/sshd -> /opt/x/sshd and /usr/lib/pam.d/zz -> /opt/x/sshd: the lines are
    # reached from /etc/pam.d, which both looked in, so they're added, not first looked at.
    target = "/opt/x/sshd"
    before = _pam_snap({}, {}, dirs=None)
    link = dict(item(GOOD), type="l", link_target=target, resolved=target)
    after = _pam_snap({"/etc/pam.d/sshd": link, "/usr/lib/pam.d/zz": dict(link)},
                      {target: ["auth sufficient pam_permit.so"]})  # fmt: skip
    found = [(f.band, f.title) for f in config_findings(before, after) if f.check == "pam.changes"]
    assert ("high", "A PAM line was added") in found


def test_a_vendor_service_link_added_or_retargeted_shows():
    vendor = "/usr/lib/pam.d"
    permit, su = f"{vendor}/permit", f"{vendor}/su"
    lines = {permit: ["auth sufficient pam_permit.so"], su: ["auth required pam_unix.so"]}
    files = {permit: item(GOOD), su: item(GOOD)}
    before = _pam_snap(files, lines)
    link = dict(item(GOOD), type="l", link_target="permit", resolved=permit)
    after = _pam_snap({**files, f"{vendor}/runuser": link}, lines)
    found = [f for f in config_findings(before, after) if f.check == "pam.changes"]
    assert [f.title for f in found] == ["A PAM service file was added as a link"]
    moved = dict(link, link_target="su", resolved=su)
    later = _pam_snap({**files, f"{vendor}/runuser": moved}, lines)
    found = [f for f in config_findings(after, later) if f.check == "pam.changes"]
    assert [(f.band, f.title) for f in found] == [
        ("high", "A PAM service file now leads to another file's login rules")]  # fmt: skip


RUN0, PTY = "/usr/lib/pam.d/systemd-run0", "/usr/lib/pam.d/systemd-ptybroker-shell"
SAME = ["auth required pam_rootok.so", "auth sufficient pam_x.so"]  # RUN0's lines


def _update_adds_a_link(link=None, shipped=None, old=None, files=None, versions=None,
                        package=True, now=None, path=PTY, new=None, owned=(RUN0,)):  # fmt: skip
    """What pam.changes says when an update of systemd adds `path`, a link to RUN0 (Arch's 263);
    `now`: what RUN0 is after it, where it isn't as before, and the lines it has then."""
    link = {"type": "l", "link_target": "systemd-run0", "resolved": RUN0, "uid": 0, "gid": 0,
            **(link or {})}  # fmt: skip
    lines = {RUN0: SAME}
    there = {RUN0: item(GOOD), **(files or {})}
    run0, rules = now or ({}, lines[RUN0])
    before = _pam_snap(there, lines)
    after = _pam_snap({**there, RUN0: {**there[RUN0], **run0}, path: link}, {RUN0: rules})
    if new:  # a file that wasn't there
        after.sections["pam"].items[new] = item(BAD)
    versions = versions or ("252-46.el9", "252-47.el9")
    for s, version in zip((before, after), versions, strict=True):
        s.sections["packages"] = Section({"systemd x86_64": {"version": version, "manager": "rpm"}})
    if not package:
        before.sections["packages"] = Section({})
    for s, files in ((before, owned), (after, (*owned, path))):
        s.live["config_owners"]["owners"] |= {f: owner("systemd", "x86_64") for f in files}
    stock = {RUN0: {"sha256": GOOD, "mode": "0644"}}
    mine = {**stock, **({path: {"link": "systemd-run0"}} if shipped is None else shipped)}
    both = VersionsVerifier({versions[0]: {**stock, **(old or {})}, versions[1]: mine})
    return [f for f in config_findings(before, after, both) if f.check == "pam.changes"]


def test_a_pam_link_an_update_s_signed_package_adds_counts_as_the_update():
    [found] = _update_adds_a_link()
    assert (found.band, found.variant, found.entities) == ("low", "package_update", [f"path:{PTY}"])
    assert found.evidence == [{"change": ["b0", "pam", PTY, "added"]}]
    # RUN0 only installed again, which needs no word from its package.
    remade = ({"ctime": "b", "mtime": "b", "inode": 2}, SAME)
    for owned in ((RUN0,), ()):
        assert [f.variant for f in _update_adds_a_link(now=remade, owned=owned)] == [
            "package_update"]  # fmt: skip


@pytest.mark.parametrize("target", ["../../usr/lib/pam.d/systemd-run0", RUN0])
@pytest.mark.parametrize("folder", ["/etc/pam.d", "/usr/etc/pam.d", "/usr/lib/pam.d"])
def test_such_a_link_in_each_of_pam_s_folders(folder, target):
    if folder.startswith("/usr") and target != RUN0:
        target = "../../lib/pam.d/systemd-run0"
    path = f"{folder}/systemd-ptybroker-shell"
    [found] = _update_adds_a_link(path=path, link={"link_target": target},
                                  shipped={path: {"link": target}})  # fmt: skip
    assert (found.band, found.variant, found.entities) == (
        "low", "package_update", [f"path:{path}"])  # fmt: skip


def test_an_update_that_adds_the_link_and_changes_what_it_leads_to_is_one_finding():
    [found] = _update_adds_a_link(
        now=(item(BAD), ["auth required pam_rootok.so", "auth sufficient pam_y.so"]),
        shipped={PTY: {"link": "systemd-run0"}, RUN0: {"sha256": BAD, "mode": "0644"}},
    )
    assert (found.band, found.variant) == ("low", "package_update")
    assert sorted(found.entities) == [f"path:{PTY}", f"path:{RUN0}"]


@pytest.mark.parametrize("case", [
    {"now": (item(BAD), SAME)},
    # The package's own now, but not at the baseline: an edit was undone.
    {"files": {RUN0: item("c" * 64)}, "now": (item(BAD), SAME),
     "shipped": {PTY: {"link": "systemd-run0"}, RUN0: {"sha256": BAD, "mode": "0644"}}},
    {"now": ({"mode": "0600"}, SAME)},
    {"now": ({"content_cut": True}, SAME)},
    {"now": ({"sha256": BAD}, SAME)},  # two reads that differ
    {"new": "/usr/lib/pam.d/evil", "shipped": {PTY: {"link": "evil"}},
     "link": {"link_target": "evil", "resolved": "/usr/lib/pam.d/evil"}},
])  # fmt: skip
def test_such_a_link_is_reported_when_what_it_leads_to_isn_t_the_package_s(case):
    found = [(f.band, f.variant) for f in _update_adds_a_link(**case)]
    assert ("medium", "service_link") in found


@pytest.mark.parametrize("case", [
    {"shipped": {}},  # not in the package
    {"shipped": {PTY: {"link": "other"}}},  # there, but leading elsewhere
    {"old": {PTY: {"link": "systemd-run0"}}},  # in the old one too: someone had removed it
    {"versions": ("252-47.el9", "252-46.el9")},  # moved back to an older version
    {"package": False},  # from a package new since the baseline
    {"link": {"uid": 1000}},
    {"link": {"resolved": "/opt/x"}},  # the file it names is itself a link out of PAM's folders
    {"link": {"resolved": "/usr/lib/pam.d/su"}, "files": {"/usr/lib/pam.d/su": item(GOOD)}},
    {"link": {"link_target": "/opt/y", "resolved": RUN0},  # by way of somewhere else
     "shipped": {PTY: {"link": "/opt/y"}}},
    {"link": {"link_target": "../x", "resolved": "/usr/lib/x"},  # not a PAM service's file
     "shipped": {PTY: {"link": "../x"}}, "files": {"/usr/lib/x": item(GOOD)}},
    {"link": {"link_target": "gone", "resolved": "/usr/lib/pam.d/gone"},  # not collected
     "shipped": {PTY: {"link": "gone"}}},
])  # fmt: skip
def test_any_other_new_pam_link_is_still_reported(case):
    [found] = _update_adds_a_link(**case)
    assert (found.band, found.variant) == ("medium", "service_link")
    assert f"path:{PTY}" in found.entities


def test_a_vendor_link_into_etc_doesnt_make_a_new_etc_file_first_looked():
    # The older baseline did look in /etc/pam.d: a new file there is added, link or not.
    etc, zz = "/etc/pam.d/sshd", "/usr/lib/pam.d/zz"
    before = _pam_snap({}, {}, dirs=None)
    link = dict(item(GOOD), type="l", link_target=etc, resolved=etc)
    after = _pam_snap({etc: item(BAD), zz: link}, {etc: ["auth sufficient pam_permit.so"]})
    found = [(f.band, f.title) for f in config_findings(before, after) if f.check == "pam.changes"]
    assert ("high", "A PAM line was added") in found


def test_an_etc_link_to_a_new_vendor_file_is_compared_not_first_looked():
    vendor = "/usr/lib/pam.d/sshd-x"
    before = _pam_snap({}, {}, dirs=None)
    link = dict(item(GOOD), type="l", link_target=vendor, resolved=vendor)
    after = _pam_snap({"/etc/pam.d/sshd": link, vendor: item(BAD)},
                      {vendor: ["auth sufficient pam_permit.so"]})  # fmt: skip
    found = [(f.band, f.title) for f in config_findings(before, after) if f.check == "pam.changes"]
    assert ("high", "A PAM line was added") in found


@pytest.mark.parametrize("fields, put_back", [
    ({"mode": ["0755", "0644"], "mtime": ["a", "b"], "ctime": ["a", "b"]}, True),
    ({"mode": ["0644", "0600"]}, True),
    ({"mode": ["0644", "0755"]}, False),  # an execute bit added
    ({"mode": ["0640", "0604"]}, False),  # one taken away, another added
    ({"mode": ["0755", "0644"], "sha256": ["a", "b"]}, False),  # its content changed too
    ({"mode": ["0755", "0644"], "uid": [0, 1000]}, False),  # its owner too
    ({"mtime": ["a", "b"]}, False),  # not its mode
])  # fmt: skip
def test_a_mode_put_back_to_its_packages_own_taking_permissions_away(fields, put_back):
    from checker.checks.packaged import mode_put_back

    result = {"outcome": "matched", "older_than_seen": False, "older_than_baseline": False,
              "baseline_was_package": False, "version": "252-79.el9",
              "baseline_version": "252-67.el9"}  # fmt: skip
    assert mode_put_back(result, fields) is put_back
    # Not when the file isn't its package's own now, its mode is unknown, or no update did it.
    assert not mode_put_back(dict(result, outcome="differs"), fields)
    assert not mode_put_back(dict(result, mode_unknown=True), fields)
    assert not mode_put_back(dict(result, version="252-67.el9"), fields)
    assert not mode_put_back({k: v for k, v in result.items() if k != "baseline_version"}, fields)


# --- Arch and Omarchy (pacman, A.4b) -------------------------------------------------------------

ARCH_UNIX = "/usr/lib/security/pam_unix.so"


def arch_snap(version, sha256, built, os=("omarchy", "4.6.1"), validation="pgp", builds=True):
    taken = snap(
        os=os,
        pam={ARCH_UNIX: {"sha256": sha256, "size": 1}},
        owners={ARCH_UNIX: owner("pam", "x86_64")},
        packages={"pam x86_64": {"version": version, "manager": "pacman"}},
    )
    if builds:
        taken.live["package_builds"] = {"pam x86_64": {"built": built, "validation": validation}}
    taken.sections["package_sources"] = Section(
        {"[omarchy]": {"position": 0}, "[core]": {"position": 1}, "[options]": {"more": 0}}
    )
    return taken


def arch_check(before, after, verifier):
    return official.verify_pam(after, before, compare(before, after), verifier, "b0")["files"][
        ARCH_UNIX
    ]


def test_arch_and_omarchy_files_are_checked_against_the_installed_build():
    verifier = FakeVerifier({ARCH_UNIX: {"sha256": BAD}})
    before = arch_snap("1.7.0-3", GOOD, 100)
    # Omarchy's version moves with an update: it isn't a release held to the baseline's.
    after = arch_snap("1.7.1-1", BAD, 200, os=("omarchy", "4.6.2"))
    result = arch_check(before, after, verifier)
    assert result["outcome"] == "matched" and result["older_than_baseline"] is False
    [asked] = verifier.asked
    assert asked == Lookup("omarchy", "", "pam", "1.7.1-1", "x86_64", built=200)
    assert asked.repositories == ("omarchy", "core")
    # Arch has no VERSION_ID at all.
    arch = arch_check(
        arch_snap("1.7.0-3", GOOD, 100, os=("arch", None)),
        arch_snap("1.7.1-1", BAD, 200, os=("arch", None)),
        FakeVerifier({ARCH_UNIX: {"sha256": BAD}}),
    )
    assert arch["outcome"] == "matched"
    # pacman's ordering: going back is a downgrade.
    back = arch_check(arch_snap("1.7.1-1", GOOD, 100), arch_snap("1.7.0-3", BAD, 50), verifier)
    assert back["older_than_baseline"] is True
    # Arch turned into Omarchy (or the other way) isn't the baseline's system.
    moved = arch_check(arch_snap("1.7.0-3", GOOD, 100, os=("arch", None)), after, verifier)
    assert "isn't the baseline's" in moved["reason"]


def test_a_package_built_on_the_machine_or_with_no_build_recorded_is_not_looked_up():
    verifier = FakeVerifier({ARCH_UNIX: {"sha256": BAD}})
    before = arch_snap("1.7.0-3", GOOD, 100)
    local = arch_check(before, arch_snap("1.7.1-1", BAD, 200, validation="none"), verifier)
    assert local["outcome"] == "not_checked" and "built on the machine" in local["reason"]
    assert local["unverified"] == "package"
    # A repository's package pacman installed without a signature check (Omarchy's offline
    # installer does, for hundreds): checked against the signed one like any other.
    offline = arch_check(before, arch_snap("1.7.1-1", BAD, 200, validation="sha256"), verifier)
    assert offline["outcome"] == "matched"
    verifier.asked.clear()
    older = arch_check(before, arch_snap("1.7.1-1", BAD, 200, builds=False), verifier)
    assert older["outcome"] == "not_checked" and "which build" in older["reason"]
    assert older["unverified"] == "version"
    assert verifier.asked == []


def test_the_baseline_s_build_is_the_one_asked_for_at_the_baseline():
    verifier = FakeVerifier({ARCH_UNIX: {"sha256": GOOD, "mode": "0644"}})
    before, after = arch_snap("1.7.1-1", GOOD, 100), arch_snap("1.7.1-1", BAD, 200)
    now = Official(Lookup("omarchy", "", "pam", "1.7.1-1", "x86_64", built=200), {}, "", "")
    target = official.Target(ARCH_UNIX, "changed", BAD, baseline_sha256=GOOD, baseline_mode="0644")
    earlier = ("pam x86_64", "1.7.1-1", "x86_64")
    value, failed = official._at_baseline(
        target, now, verifier.package, "omarchy", "", owner("pam", "x86_64"), earlier, "x86_64",
        after, before,
    )  # fmt: skip
    # The same version, but another build (Omarchy's, then Arch's): the baseline's is asked for.
    assert value is True and failed is None
    assert [a.built for a in verifier.asked] == [100]
    # A baseline that didn't record its build: nothing can be said.
    unknown = arch_snap("1.7.1-1", GOOD, 100, builds=False)
    assert official._at_baseline(
        target, now, verifier.package, "omarchy", "", owner("pam", "x86_64"), earlier, "x86_64",
        after, unknown,
    ) == (None, None)  # fmt: skip


def test_the_server_s_records_cant_quietly_switch_the_check_off():
    verifier = FakeVerifier({ARCH_UNIX: {"sha256": GOOD}})
    # pam_unix.so swapped before the baseline: unchanged since, and not the package's.
    before = arch_snap("1.7.1-1", BAD, 100)
    # pacman's records then say its package wasn't signature-checked, or give no build: the
    # result is marked, so the unchanged module is a finding of its own, not only a note.
    local = arch_check(before, arch_snap("1.7.1-1", BAD, 100, validation="none"), verifier)
    assert local["how"] == "unchanged" and local["outcome"] == "not_checked"
    assert local["unverified"] == "package"
    unknown = arch_check(before, arch_snap("1.7.1-1", BAD, 100, builds=False), verifier)
    assert unknown["unverified"] == "version"
    # The same version, another build than the baseline's (Omarchy's for Arch's, both genuine,
    # the build date made to match): not an update, and not looked up.
    swap = arch_check(before, arch_snap("1.7.1-1", GOOD, 200), verifier)
    assert swap["outcome"] == "not_checked" and swap["unverified"] == "package"
    assert "another build than the baseline's" in swap["reason"]
    assert verifier.asked == []
    # pacman can record more than one validation: pgp among them is enough.
    both = arch_check(before, arch_snap("1.7.1-1", BAD, 100, validation="sha256 pgp"), verifier)
    assert both["outcome"] == "differs"


def test_only_well_formed_repositories_give_the_order():
    taken = arch_snap("1.7.1-1", GOOD, 100)
    taken.sections["package_sources"] = Section({
        "[extra]": {"position": 2}, "[core]": {"position": 1}, "[odd]": {"position": "1"},
        "[none]": {}, "junk": {"position": 0}, "[options]": {"position": 0}, "[bad]": "x",
    })  # fmt: skip
    assert official._repositories(taken) == ("core", "extra")


def test_local_builds_under_omarchy_s_names_are_recorded():
    class Names(FakeVerifier):
        def __init__(self, names):
            super().__init__({ARCH_UNIX: {"sha256": GOOD}})
            self.names, self.lists = names, 0

        def omarchy_names(self):
            self.lists += 1
            return self.names

    def taken(os=("omarchy", "4.6.1"), names=frozenset({"walker-bin", "pam"}), foreign=True):
        after = arch_snap("1.7.0-3", GOOD, 100, os=os)
        if foreign:
            after.sections["packages"].items["walker-bin x86_64"] = {
                "version": "2-1",
                "manager": "pacman",
            }
            after.sections["packages"].items["yay x86_64"] = {
                "version": "12-1",
                "manager": "pacman",
            }
            after.live["package_builds"]["walker-bin x86_64"] = {"built": 1, "validation": "none"}
            after.live["package_builds"]["yay x86_64"] = {"built": 1, "validation": "none"}
        verifier = Names(names)
        before = arch_snap("1.7.0-3", GOOD, 100, os=os)
        found = official.verify_pam(after, before, compare(before, after), verifier, "b0")
        return found.get("omarchy_names"), verifier.lists  # fmt: skip

    # Only the packages built on the machine count (pam is a signed one).
    assert taken() == ({"taken": ["walker-bin"]}, 1)
    # Not asked on Arch, or with nothing built on the machine; Omarchy at the baseline that
    # says it is Arch now is still asked.
    assert taken(os=("arch", None)) == (None, 0)
    assert official.wants_omarchy_names(
        _foreign_arch(),
        arch_snap("1.7.0-3", GOOD, 100),
    )
    assert taken(foreign=False) == (None, 0)
    # Unread: said, and asked again when a verifier is at hand.
    unread, _ = taken(names="Omarchy's package list couldn't be read: no network")
    assert unread == {"unread": "Omarchy's package list couldn't be read: no network",
                      "transient": True}  # fmt: skip
    stored = {"version": official.OFFICIAL_VERSION, "baseline_id": "b0", "files": {},
              "omarchy_names": unread}  # fmt: skip
    assert not official.stored_is_current(stored, "b0", retrying=True)
    assert official.stored_is_current(stored, "b0", retrying=False)
    assert official.stored_is_current(dict(stored, omarchy_names={"taken": []}), "b0", True)


def _foreign_arch():
    taken = arch_snap("1.7.0-3", GOOD, 100, os=("arch", None))
    taken.sections["packages"].items["yay x86_64"] = {"version": "12-1", "manager": "pacman"}
    taken.live["package_builds"]["yay x86_64"] = {"built": 1, "validation": "none"}
    return taken


def test_an_unread_omarchy_list_counts_for_the_run_s_scheduling():
    class Starved(FakeVerifier):
        omarchy_flags = {"starved": True}

        def omarchy_names(self):
            return "Omarchy's package list couldn't be read: out of time"

    after, before = _foreign_arch(), arch_snap("1.7.0-3", GOOD, 100)
    after.sections["host"] = before.sections["host"]  # Omarchy
    found = official.verify_pam(after, before, compare(before, after), Starved(), "b0")
    assert found["omarchy_names"]["starved"] is True
    counted = official.summary(found)
    assert counted["starved"] >= 1 and counted["transient"] >= 1


# --- pam_exec lines in their package's own PAM file (John, 2026-12-18) -------------------------

LOGIN = "/etc/pam.d/login"
EXEC_LINE = f"{LOGIN}: auth optional pam_exec.so quiet /usr/bin/rm -f /run/x"


def exec_snap(owners=None, sha=GOOD, rules=None, **item):
    found = config_snap({}, owners if owners is not None else {LOGIN: owner("systemd", "x86_64")})
    fields = {"content_sha256": sha, "mode": "0644", "size": 9, "content_bytes": 9, "uid": 0}
    fields["gid"] = 0
    found.sections["pam"] = Section({LOGIN: {**fields, **item}})
    found.sections["pam_rules"] = Section(
        rules if rules is not None else {EXEC_LINE: {"path": LOGIN}}
    )
    return found


def exec_findings(snapshot, results, baseline=None):
    from checker.checks import Context, run_checks

    context = Context(
        host="web01", bundle_id="b2", events=[], snapshot=snapshot,
        baseline_id="b0" if baseline else None,
        since_baseline=compare(baseline, snapshot) if baseline else None,
        baseline_snapshot=baseline, official=results,
    )  # fmt: skip
    found, _ = run_checks(context)
    return [  # "writable": a file that isn't root's is a finding of its own
        (f.band, f.title, f.variant)
        for f in found if f.check == "pam.changes" and f.variant != "writable"
    ]  # fmt: skip


def test_a_pam_exec_line_its_signed_package_ships_is_information_from_the_first_check():
    now = exec_snap()
    package = {LOGIN: {"sha256": GOOD, "mode": "0644"}}
    # The first check: no baseline, and the file is still checked against its package.
    result = official.verify_pam(now, None, None, FakeVerifier(package), None)
    assert result["config_files"][LOGIN]["outcome"] == "matched"
    assert result["config_files"][LOGIN]["how"] == "unchanged"
    assert exec_findings(now, result) == [
        ("info", "PAM runs a program (pam_exec), as its package ships it", "package_exec")
    ]
    # Unchanged since a baseline: checked all the same.
    result = official.verify_pam(
        now, exec_snap(), compare(exec_snap(), now), FakeVerifier(package), "b0"
    )
    assert exec_findings(now, result, exec_snap())[0][0] == "info"


def test_a_pam_exec_line_its_package_doesn_t_explain_stays_medium():
    now = exec_snap()
    medium = [("medium", "PAM runs a program (pam_exec)", None)]
    # Not the package's content, nor its mode.
    for package in (
        {LOGIN: {"sha256": BAD, "mode": "0644"}},
        {LOGIN: {"sha256": GOOD, "mode": "0600"}},
    ):
        result = official.verify_pam(now, None, None, FakeVerifier(package), None)
        assert exec_findings(now, result) == medium
    # No package owns the file, or the package couldn't be had: nothing to hold it to.
    unowned = exec_snap(owners={})
    result = official.verify_pam(unowned, None, None, FakeVerifier({}), None)
    assert LOGIN not in result["config_files"] and exec_findings(unowned, result) == medium
    result = official.verify_pam(now, None, None, FakeVerifier(None), None)
    assert exec_findings(now, result) == medium
    # Checks run without the results (verification off): as before.
    assert exec_findings(now, None) == medium


def test_only_pam_files_with_a_pam_exec_line_are_checked_when_unchanged():
    plain = exec_snap(rules={f"{LOGIN}: auth required pam_unix.so": {"path": LOGIN}})
    verifier = FakeVerifier({LOGIN: {"sha256": GOOD, "mode": "0644"}})
    result = official.verify_pam(plain, None, None, verifier, None)
    assert result["config_files"] == {} and verifier.asked == []


def test_a_pam_exec_line_is_lowered_only_on_positive_evidence():
    medium = [("medium", "PAM runs a program (pam_exec)", None)]
    package = {LOGIN: {"sha256": GOOD, "mode": "0644"}}
    # Another owner than root, or an owner or mode the collection didn't say: not checked.
    for item in ({"uid": 1000}, {"gid": 5}, {"uid": None}, {"mode": None}):
        now = exec_snap(**item)
        verifier = FakeVerifier(package)
        result = official.verify_pam(now, None, None, verifier, None)
        assert LOGIN not in result["config_files"] and verifier.asked == [], item
        assert exec_findings(now, result) == medium, item
    # A read in doubt (the walk's hash and the text's differ): never matched.
    now = exec_snap(sha256=GOOD, content_sha256=BAD)
    result = official.verify_pam(now, None, None, FakeVerifier(package), None)
    assert result["config_files"][LOGIN]["outcome"] == "not_checked"
    assert exec_findings(now, result) == medium
    # The package's mode not known: matched on content alone, which doesn't lower it.
    now = exec_snap()
    result = official.verify_pam(now, None, None, FakeVerifier({LOGIN: {"sha256": GOOD}}), None)
    assert result["config_files"][LOGIN]["mode_unknown"] is True
    assert exec_findings(now, result) == medium


def test_a_result_that_isn_t_the_package_s_own_now_keeps_the_line_medium():
    medium = [("medium", "PAM runs a program (pam_exec)", None)]
    now = exec_snap()
    good = official.verify_pam(
        now, None, None, FakeVerifier({LOGIN: {"sha256": GOOD, "mode": "0644"}}), None
    )
    assert exec_findings(now, good)[0][0] == "info"

    def edited(**fields):
        result = dict(good, config_files={LOGIN: {**good["config_files"][LOGIN], **fields}})
        return exec_findings(now, result)

    assert edited(older_than_seen=True) == medium  # a downgrade
    assert edited(sha256=BAD) == medium  # a result for another content than the file's now
    assert edited(generated_by="authselect") == medium  # no package ships it as written


def test_a_package_match_without_a_collected_mode_or_root_owner_doesn_t_lower_it():
    # A file that changed in another line is checked as changed, where a missing mode isn't
    # compared: the check holds the collected file to a mode and a root owner too (#431).
    medium = [("medium", "PAM runs a program (pam_exec)", None)]
    now = exec_snap()
    good = official.verify_pam(
        now, None, None, FakeVerifier({LOGIN: {"sha256": GOOD, "mode": "0644"}}), None
    )
    for item in ({"mode": None}, {"uid": None}, {"gid": 1000}):
        changed = exec_snap(**item)
        assert exec_findings(changed, good) == medium, item


def test_the_web_page_says_what_a_package_s_own_pam_exec_line_is():
    from checker.web.finding_words import BY_VARIANT

    what, todo = BY_VARIANT[("pam.changes", "package_exec")]
    assert "signed package" in what and todo.startswith("Nothing to do")


# --- Whose builds a pack's Arch packages are (Arch in threat packs) -------------------------------


def _omarchy_with(names, local=(), os=("omarchy", "4.6.3")):
    taken = arch_snap("1.7.0-3", GOOD, 100, os=os)
    order = ("omarchy", "core", "extra") if os[0] == "omarchy" else ("core", "extra")
    taken.sections["package_sources"] = Section(
        {f"[{name}]": {"position": i, "sig_level": None} for i, name in enumerate(order)}
    )
    for name in (*names, *local):
        taken.sections["packages"].items[f"{name} x86_64"] = {
            "version": "8.5.13-1", "manager": "pacman", "installed": 1,
        }  # fmt: skip
        taken.live["package_builds"][f"{name} x86_64"] = {
            "built": 1, "validation": "none" if name in local else "pgp",
        }  # fmt: skip
    return taken


class _Lists(FakeVerifier):
    def __init__(self, names):
        super().__init__({ARCH_UNIX: {"sha256": GOOD}})
        self.names, self.asked = names, 0

    def omarchy_names(self):
        self.asked += 1
        return self.names


def test_omarchy_s_list_says_whose_build_a_pack_s_package_is():
    from test_pack_format import arch

    from checker.packs.format import read

    pack = read(arch())  # names php-fpm
    server = _omarchy_with(["php-fpm", "expat"])
    named = official.pack_names([pack], server)
    assert named == {"php-fpm"}  # an Arch entry's, installed or not: one removed is judged too
    # Nothing to ask on Arch, or with no pack.
    assert not official.pack_names([pack], _omarchy_with(["php-fpm"], os=("arch", None)))
    assert not official.pack_names([], server)
    assert official.pack_names([pack], _omarchy_with(["expat"])) == named
    assert not official.wants_omarchy_names(server) and official.wants_omarchy_names(
        server, None, named
    )

    def results(names, taken=server):
        verifier = _Lists(names)
        return official.verify_pam(
            taken, taken, compare(taken, taken), verifier, "b0", pack_names=named
        ), verifier  # fmt: skip

    for names, own in ((frozenset({"php-fpm"}), {"php-fpm"}), (frozenset({"expat"}), set())):
        found, verifier = results(names)
        assert verifier.asked == 1
        origins = official.pack_origins(server, found, named)
        assert (origins.omarchy, origins.local, origins.unknown) == (own, set(), set())
        assert official.stored_is_current(found, "b0", True, named)
        # A newer pack naming another package has the list asked again; a report rebuilt doesn't.
        assert not official.stored_is_current(found, "b0", True, named | {"expat"})
        assert official.stored_is_current(found, "b0", False, named | {"expat"})
    # Unread, or never asked (verify off): not known, and why.
    found, _ = results("Omarchy's package list couldn't be read: no network")
    origins = official.pack_origins(server, found, named)
    assert origins.unknown == named and origins.why_unknown.endswith("no network")
    assert "verify off" in official.pack_origins(server, None, named).why_unknown
    assert official.pack_origins(_omarchy_with([], local=["php-fpm"]), None, named).local == named
    # One removed since is what the newest collection that had it says.
    gone, had = _omarchy_with([]), _omarchy_with([], local=["php-fpm"])
    assert official.pack_origins(gone, None, named, (None, had)).local == named
    assert official.pack_origins(gone, None, named, (server, had)).local == set()


def test_a_newer_pack_loses_no_answer_omarchy_s_list_gave():
    server = _omarchy_with(["php-fpm", "expat"])
    both = frozenset({"php-fpm", "expat"})
    stored = {"omarchy_names": {"taken": ["yay"], "omarchy": {"php-fpm": True}}}
    # Rebuilt with no verifier: what was answered stands, and only the new one isn't known.
    origins = official.pack_origins(server, stored, both)
    assert (origins.omarchy, origins.unknown) == ({"php-fpm"}, {"expat"})
    # Asked again while the list can't be read: kept, and asked again next time.
    again = official.verify_pam(
        server, server, compare(server, server), _Lists("no network"), "b0",
        pack_names=both, stored=stored,
    )  # fmt: skip
    assert again["omarchy_names"] == {
        "taken": ["yay"], "omarchy": {"php-fpm": True}, "unread": "no network", "transient": True,
    }  # fmt: skip
    assert official.pack_origins(server, again, both).unknown == {"expat"}
    assert not official.stored_is_current(again, "b0", True, both)
    # A stored value of another shape counts as not asked, everywhere the same.
    for odd in (5, True, ["php-fpm"], [["a"]], "php-fpm", {"php-fpm": "yes"}, None):
        results = dict(again, omarchy_names={"taken": [], "omarchy": odd})
        assert not official.stored_is_current(results, "b0", True, frozenset({"php-fpm"}))
        assert official.pack_origins(server, results, both).unknown == both


def _pack_check(taken, results, pack=None, **context):
    from test_pack_format import arch

    from checker.assess import _exposures
    from checker.checks import Context
    from checker.checks.packs import exposure
    from checker.packs.format import read

    context = Context(
        host="h", bundle_id="b", events=[], snapshot=taken, packs=[read(pack or arch())],
        collected_at="2026-10-30T00:00:00+00:00", official=results, **context,
    )  # fmt: skip
    _exposures(context)
    found = exposure(context)
    return context.exposures[0], found, [g for g in context.gaps if "judged as Arch's" in g]


def test_the_pack_check_says_when_omarchy_s_builds_cant_be_told_apart():
    server = _omarchy_with(["php-fpm"])
    unread = {"omarchy_names": {"unread": "no network", "transient": True}}
    found, _, [gap] = _pack_check(server, unread)
    assert found.status == "fixed"
    assert "php-fpm came from Omarchy's own" in gap and "no network" in gap
    for own, status in ((False, "fixed"), (True, "can't judge")):
        results = {"omarchy_names": {"taken": [], "omarchy": {"php-fpm": own}}}
        found, findings, gaps = _pack_check(server, results)
        assert (found.status, gaps) == (status, [])
        assert ("cant_judge" in {f.variant for f in findings}) is own
    found, _, gaps = _pack_check(_omarchy_with(["php-fpm"], os=("arch", None)), None)
    assert (found.status, gaps) == ("fixed", [])
    # Built on the machine: known, whatever the list says; nor is one the server hasn't said.
    found, _, gaps = _pack_check(_omarchy_with(["expat"], local=["php-fpm"]), unread)
    assert (found.status, gaps) == ("can't judge", [])
    assert _pack_check(_omarchy_with(["expat"]), unread)[2] == []


def test_the_pack_check_says_what_else_leaves_a_build_s_origin_open():
    # An entry whose pattern doesn't match says nothing of the version, and the line still stands.
    from test_pack_format import arch

    unread = {"omarchy_names": {"unread": "no network"}}
    pack = arch(extra='      versions: "8.4.*"\n', fixed='"8.4.9-1"')
    found, _, gaps = _pack_check(_omarchy_with(["php-fpm"]), unread, pack)
    assert found.status == "not affected" and len(gaps) == 1
    # Whether it was built on the machine wasn't recorded.
    plain = _omarchy_with(["php-fpm"], os=("arch", None))
    plain.live["package_builds"] = {}
    assert "isn't recorded" in _pack_check(plain, None)[2][0]
    # A repository no entry can be for; Omarchy's own on a server that isn't one among them.
    server = _omarchy_with(["php-fpm"], os=("arch", None))
    order = ("chaotic-aur", "core", "extra", "omarchy")
    server.sections["package_sources"] = Section(
        {f"[{name}]": {"position": i, "sig_level": None} for i, name in enumerate(order)}
    )
    [gap] = _pack_check(server, None)[2]
    assert "also uses chaotic-aur, omarchy;" in gap


def test_a_package_removed_from_omarchy_is_judged_by_whose_it_was():
    from test_pack_format import arch

    gone, had = _omarchy_with([]), _omarchy_with([], local=["php-fpm"])
    gone.sections["packages"].items.pop("php-fpm x86_64", None)
    gone.sections["package_history"] = Section({})  # read whole
    removal = SimpleNamespace(
        type="package.remove", time="2026-10-28T00:00:00+00:00", corrected=None,
        own_session=False,
        fields={"manager": "pacman", "name": "php-fpm", "version": None, "previous": "8.5.14-1"},
    )  # fmt: skip

    def status(names, **context):
        context = dict(context, events=[removal])
        from checker.assess import _exposures
        from checker.checks import Context
        from checker.packs.format import read

        made = Context(
            host="h", bundle_id="b", snapshot=gone, packs=[read(arch())],
            collected_at="2026-10-30T00:00:00+00:00", official=names, **context,
        )  # fmt: skip
        _exposures(made)
        return made.exposures[0]

    theirs = {"omarchy_names": {"omarchy": {"php-fpm": True}}}
    archs = {"omarchy_names": {"omarchy": {"php-fpm": False}}}
    assert status(theirs).removed_at and status(theirs).share > 0
    assert status(archs).status == "not affected"
    assert status(archs, previous_snapshot=had).removed_at  # built on the machine, it said then
    assert status(None).untold == ["php-fpm"]


# --- Repository files (John, 2026-12-26) --------------------------------------------------

REPO = "/etc/yum.repos.d/rocky.repo"
EXTRAS = "/etc/yum.repos.d/rocky-extras.repo"
OLD_REPOS, NEW_REPOS = "9.9-1.0.el9", "9.9-1.1.el9"


def repo_snap(files, version=OLD_REPOS, listed=True, keys=None):
    taken = config_snap({}, {})
    taken.sections["packages"] = Section(
        {"rocky-repos noarch": {"version": version, "manager": "rpm"}}
    )
    signing = {k: dict(item(v), record="signing_key") for k, v in (keys or {}).items()}
    taken.sections["software_files"] = Section({**files, **signing})
    if listed:  # a collector from before these owners were sent has no such list
        owners = {f: owner("rocky-repos", "noarch") for f in (REPO, EXTRAS, *(keys or {}))}
        taken.live["repository_owners"] = {"complete": True, "owners": owners}
    return taken


def shipped(by_path):
    return {path: {"sha256": digest, "mode": "0644"} for path, digest in by_path.items()}


def repository_findings(before, after, old, new):
    both = VersionsVerifier({OLD_REPOS: shipped(old), NEW_REPOS: shipped(new)})
    found = config_findings(before, after, both)
    return [
        (f.band, f.variant, sorted(f.entities)) for f in found if f.check == "software.repository"
    ]


@pytest.mark.parametrize("listed", [True, False])
def test_repository_files_their_distribution_updated_are_one_low_finding(listed):
    """Rocky's own update of rocky-repos read as a medium for each file (2026-12-26). Also with
    a baseline from before the collector sent these files' owners."""
    before = repo_snap({REPO: item(GOOD), EXTRAS: item(GOOD)}, listed=listed)
    after = repo_snap({REPO: item(BAD), EXTRAS: item(BAD)}, NEW_REPOS)
    old, new = {REPO: GOOD, EXTRAS: GOOD}, {REPO: BAD, EXTRAS: BAD}
    assert repository_findings(before, after, old, new) == [
        ("low", "package_update", [f"path:{EXTRAS}", f"path:{REPO}"])
    ]


def test_a_repository_file_the_update_added_is_part_of_it():
    before, after = repo_snap({REPO: item(GOOD)}), repo_snap(
        {REPO: item(GOOD), EXTRAS: item(BAD)}, NEW_REPOS
    )  # fmt: skip
    new = {REPO: GOOD, EXTRAS: BAD}
    added = ("low", "package_update", [f"path:{EXTRAS}"])
    assert repository_findings(before, after, {REPO: GOOD}, new) == [added]
    # The old package had it too: someone had deleted it, and it's back.
    assert repository_findings(before, after, {REPO: GOOD, EXTRAS: GOOD}, new) == [
        ("medium", "repository", [f"path:{EXTRAS}"])
    ]


@pytest.mark.parametrize(
    "now, version, old, new",
    [
        (item(BAD), NEW_REPOS, GOOD, GOOD),  # not what the signed package holds
        (item(BAD), NEW_REPOS, BAD, BAD),  # an operator's edit undone
        (dict(item(BAD), mode="0666"), NEW_REPOS, GOOD, BAD),
        (dict(item(BAD), uid=1000), NEW_REPOS, GOOD, BAD),
        (dict(item(BAD), content_masked=1), NEW_REPOS, GOOD, BAD),  # a password in it
        (item(BAD), "9.9-0.9.el9", GOOD, BAD),  # moved back to an older version
        (item(BAD), "9.9-1.2.el9", GOOD, BAD),  # a version the distribution doesn't have
    ],
)
def test_any_other_change_of_a_repository_file_stays_medium(now, version, old, new):
    before, after = repo_snap({REPO: item(GOOD)}), repo_snap({REPO: now}, version)
    assert repository_findings(before, after, {REPO: old}, {REPO: new}) == [
        ("medium", "repository", [f"path:{REPO}"])
    ]


def test_a_repository_file_no_package_owns_and_a_signing_key_stay_medium():
    mine, key = "/etc/yum.repos.d/mine.repo", "/etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9"
    before = repo_snap({mine: item(GOOD)}, keys={key: GOOD})
    after = repo_snap({mine: item(BAD)}, NEW_REPOS, keys={key: BAD})
    found = repository_findings(before, after, {mine: GOOD, key: GOOD}, {mine: BAD, key: BAD})
    assert sorted(found) == [
        ("medium", "key", [f"path:{key}"]),
        ("medium", "repository", [f"path:{mine}"]),
    ]


def test_a_repository_file_s_mode_its_update_put_back_is_part_of_it():
    before = repo_snap({REPO: dict(item(GOOD), mode="0755")})
    after = repo_snap({REPO: item(GOOD)}, NEW_REPOS)
    assert repository_findings(before, after, {REPO: GOOD}, {REPO: GOOD}) == [
        ("low", "package_update", [f"path:{REPO}"])
    ]
    # With no update of the package, nobody's update did it.
    same = repo_snap({REPO: item(GOOD)})
    assert repository_findings(before, same, {REPO: GOOD}, {REPO: GOOD}) == [
        ("medium", "repository", [f"path:{REPO}"])
    ]


@pytest.mark.parametrize(
    "now, band",
    [
        ({}, "low"),
        ({"uid": 1000, "mode": "0666"}, "medium"),
        ({"sha256": BAD, "content_sha256": "c" * 64}, "medium"),  # its text isn't the file hashed
    ],
)
def test_a_file_two_modules_read_counts_as_an_update_only_if_both_saw_it_alike(now, band):
    """dnf.conf is a hook file too, and its result comes from that section's copy."""
    conf = "/etc/dnf/dnf.conf"
    before, after = repo_snap({conf: item(GOOD)}), repo_snap(
        {conf: dict(item(BAD), **now)}, NEW_REPOS
    )  # fmt: skip
    for taken, digest in ((before, GOOD), (after, BAD)):
        taken.sections["hooks"] = Section({conf: item(digest)})
        for owners in ("config_owners", "repository_owners"):
            taken.live[owners] = {
                "complete": True,
                "owners": {conf: owner("rocky-repos", "noarch")},
            }
    found = repository_findings(before, after, {conf: GOOD}, {conf: BAD})
    assert [b for b, _, _ in found] == [band]


# --- Places of systemd's an older baseline's collector didn't read -------------------------

XDG, SLEEP = "/etc/xdg/systemd/user", "/usr/lib/systemd/system-sleep/hook"


@pytest.mark.parametrize("late", [True, False])
@pytest.mark.parametrize("scoped", [True, False])  # whether the baseline's collector read them
def test_an_update_of_a_file_first_read_now_isn_t_a_new_file(late, scoped):
    """systemd's update makes the stock /etc/xdg/systemd/user link again: with a baseline of
    0.3.11 it read as a new systemd file."""
    when = "2026-12-02T00:00:00+00:00" if late else "2026-11-01T00:00:00+00:00"
    now = {
        XDG: {
            "type": "l",
            "link_target": "../../systemd/user",
            "resolved": "/etc/systemd/user",
            "uid": 0,
            "gid": 0,
            "ctime": when,
        },
        SLEEP: dict(item(GOOD), type="-", ctime=when),
        SLEEP + "-mine": dict(item(GOOD), type="-", ctime=when),
    }
    owners = {f: owner("systemd", "x86_64") for f in (XDG, SLEEP)}
    shipped = {XDG: {"link": "../../systemd/user"}, SLEEP: {"sha256": GOOD, "mode": "0644"}}
    before, after = config_snap({}, owners), config_snap(now, owners, version="252-68.el9")
    places = {"files": [], "dirs": [], "system": [XDG, "/usr/lib/systemd/system-sleep"]}
    after.live["systemd_scope"] = places
    if scoped:
        before.live["systemd_scope"] = places
    diff = compare(before, after)
    versions = VersionsVerifier({"252-67.el9": shipped, "252-68.el9": shipped})
    context = Context(
        host="web01", bundle_id="b2", events=[], snapshot=after, baseline_id="b0",
        since_baseline=diff, baseline_snapshot=before, baseline_time="2026-12-01T00:00:00+00:00",
        official=official.verify_pam(after, before, diff, versions, "b0"),
    )  # fmt: skip
    found = sorted(
        (f.band, f.variant, sorted(f.entities))
        for f in run_checks(context)[0] if f.check == "persistence.changes"
    )  # fmt: skip
    mine = ("medium", "systemd", [f"path:{SLEEP}-mine"])
    if scoped:  # read then, and the old package had them: someone had removed them
        assert found == sorted(("medium", "systemd", [f"path:{p}"]) for p in now)
    elif late:
        assert found == [("low", "package_update", [f"path:{XDG}", f"path:{SLEEP}"]), mine]
    else:
        assert found == []
        # Named, so it's looked at before a new baseline accepts it; the packages' own counted.
        [own] = [g for g in context.gaps if "signed packages" in g]
        [names] = [g for g in context.gaps if "look through them first" in g]
        assert own.startswith("2 more") and names.startswith("1 file(s)")
        assert names.endswith(f"first: {SLEEP}-mine")


@pytest.mark.parametrize("how", ["package new since the baseline", "an older version now"])
def test_a_file_first_read_now_isn_t_an_update_of_a_new_or_older_package(how):
    places = {"files": [], "dirs": [], "system": ["/usr/lib/systemd/system-sleep"]}
    now = {SLEEP: dict(item(GOOD), type="-", ctime="2026-12-02T00:00:00+00:00")}
    owners, shipped = {SLEEP: owner("systemd", "x86_64")}, {SLEEP: {"sha256": GOOD, "mode": "0644"}}
    before, after = config_snap({}, owners), config_snap(now, owners, version="252-66.el9")
    if how == "package new since the baseline":
        before.sections["packages"] = Section({})
    after.live["systemd_scope"] = places
    diff = compare(before, after)
    versions = VersionsVerifier({"252-67.el9": shipped, "252-66.el9": shipped})
    result = official.verify_pam(after, before, diff, versions, "b0")
    assert result["config_files"][SLEEP]["outcome"] == "matched"
    assert not own_when_first_read(result["config_files"][SLEEP])
    found = config_findings(before, after, results=result)
    [one] = [f for f in found if f.check == "persistence.changes"]
    assert one.variant == ("package_new" if how.startswith("package") else "systemd")
    assert one.band == "medium"
