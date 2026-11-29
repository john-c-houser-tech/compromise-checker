"""authselect's generated PAM files checked against the signed templates (#250's P.5), on the
deploy-day golden case: Rocky 9's update from authselect-libs 1.2.6-3 to 1.2.7-1 added
switchable-auth, and its pam_debug line read as a high "PAM line was added"."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import importlib.util
import sys
from pathlib import Path

from checker import authselect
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
    before = pam_findings(run_case(dict(case, official=None)))  # not checked: as it was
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


# --- nsswitch.conf (P.5b) ------------------------------------------------------------------

NSSWITCH = "/etc/authselect/nsswitch.conf"
USER = "/etc/authselect/user-nsswitch.conf"
LINK = "/etc/nsswitch.conf"
USER_TEXT = (DATA / "user-nsswitch.conf").read_text()  # glibc's own, as the image had it


def nsswitch_text(case, which, version, user=USER_TEXT):
    """The nsswitch.conf authselect writes, with this collection's preamble date."""
    snapshot = case["snapshots"][case[which]]
    date = snapshot["live"]["authselect_text"]["/etc/authselect/system-auth"][0]
    template = (DATA / version / "sssd" / "nsswitch.conf").read_text()
    body = authselect.nsswitch(template, [], user)
    return f"{date}\n# Do not modify this file manually.\n\n{body}"


def test_the_rebuild_is_exactly_the_servers_nsswitch_conf():
    # The case was collected whole (P.5b's collector): rebuilt from the signed template and
    # the server's own user-nsswitch.conf, nsswitch.conf is the server's byte for byte. (That
    # user file is glibc's, kept here, but for its passwd and group lines, maps the profile
    # sets, which authselect leaves out.)
    case = load_case(CASE)
    for which, version in (("baseline", "1.2.6-3"), ("target", "1.2.7-1")):
        snapshot = case["snapshots"][case[which]]
        assert snapshot["live"]["authselect_user_nsswitch"] is True
        user = "\n".join(snapshot["live"]["authselect_text"][USER]) + "\n"
        assert nsswitch_text(case, which, version, user) == nsswitch_text(case, which, version)
        raw = nsswitch_text(case, which, version, user).encode()
        item = snapshot["sections"]["network_files"]["items"][NSSWITCH]
        assert (len(raw), hashlib.sha256(raw).hexdigest()) == (
            item["size"],
            item["content_sha256"],
        ), which


def _whole(item, raw):
    item.update(content_sha256=hashlib.sha256(raw).hexdigest(), size=len(raw),
                content_bytes=len(raw), content_masked=None)  # fmt: skip


def with_new_collector(case, user_then=USER_TEXT, user_now=USER_TEXT):
    """The case as a P.5b collector would have sent it: nsswitch.conf whole, and the operator's
    user-nsswitch.conf kept, at both ends."""
    case = copy.deepcopy(case)
    for which, version, user in (("baseline", "1.2.6-3", user_then),
                                 ("target", "1.2.7-1", user_now)):  # fmt: skip
        snapshot = case["snapshots"][case[which]]
        raw = nsswitch_text(case, which, version, user).encode()
        _whole(snapshot["sections"]["network_files"]["items"][NSSWITCH], raw)
        kept = snapshot["live"]["authselect_text"]
        kept[NSSWITCH] = raw.decode().split("\n")[:-1]
        snapshot["live"]["authselect_user_nsswitch"] = True
        item = {"mode": "0644", "uid": 0, "gid": 0, "record": "config_file"}
        _whole(item, user.encode())
        snapshot["sections"]["pam"]["items"][USER] = item
        kept[USER] = user.split("\n")[:-1]
    return case


def test_nsswitch_conf_and_its_link_are_authselects_own_after_the_update():
    case = with_new_collector(load_case(CASE))
    config = check(case)
    made, link = config[NSSWITCH], config[LINK]
    assert made["outcome"] == "matched" and made["baseline_was_package"] is True, made
    assert link["outcome"] == "matched" and link["link_target"] == NSSWITCH, link
    findings = run_case(with_results(case, config))["findings"]
    network = [f for f in findings if f["check"] == "net.config"]
    assert not any(f["band"] == "medium" and NSSWITCH in f["summary"] for f in network)
    assert not any(f["band"] == "medium" and f["summary"].endswith(LINK) for f in network)
    [update] = [f for f in network if f.get("variant") == "package_update"]
    assert update["band"] == "low"
    assert {f"path:{NSSWITCH}", f"path:{LINK}"} <= set(update["entities"])
    assert "as authselect builds it from the signed package" in update["summary"]


def test_an_edit_to_user_nsswitch_conf_is_not_an_update():
    edited = USER_TEXT.replace("hosts:      files dns myhostname", "hosts:      dns files")
    assert edited != USER_TEXT
    case = with_new_collector(load_case(CASE), user_now=edited)
    config = check(case)
    assert config[NSSWITCH]["outcome"] == "not_checked"
    assert "changed since the baseline" in config[NSSWITCH]["reason"]
    assert config[LINK]["outcome"] == "not_checked"


def test_an_older_collector_s_baseline_leaves_nsswitch_unexplained():
    case = with_new_collector(load_case(CASE))
    del case["snapshots"][case["baseline"]]["live"]["authselect_user_nsswitch"]
    result = check(case)[NSSWITCH]
    assert result["outcome"] == "not_checked" and "wasn't looked for" in result["reason"]


def test_a_link_pointing_elsewhere_is_not_authselects():
    case = with_new_collector(load_case(CASE))
    item = case["snapshots"][case["target"]]["sections"]["network_files"]["items"][LINK]
    item["link_target"] = "/tmp/nsswitch.conf"
    assert check(case)[LINK]["outcome"] == "not_checked"


def test_the_profiles_maps_leave_the_user_file_as_authselect_does():
    template = "passwd: sss files\nhosts: files\n"
    # A user map whose name begins one of the profile's (C's strncmp) goes; others stay.
    user = "pass: x\npasswd: files\nautomount: files\n# a comment\n"
    assert authselect.nsswitch(template, [], user).endswith(
        "hosts: files\n\n# Included from /etc/authselect/user-nsswitch.conf\n\n"
        "automount: files\n# a comment\n"
    )
    # Nothing of the user file left, or none: no "Included" part.
    only = authselect.nsswitch(template, [], "passwd: files\n")
    assert (
        only == authselect.NSSWITCH_PREAMBLE + template == authselect.nsswitch(template, [], None)
    )


def test_the_collector_sends_authselects_nsswitch_files_whole():
    # Else the text isn't kept and the check can't run: no masking rule may touch them.
    spec = importlib.util.spec_from_file_location(
        "collector", Path(__file__).parents[1] / "checker" / "collector" / "collector.py"
    )
    collector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(collector)
    case = load_case(CASE)
    for which, version in (("baseline", "1.2.6-3"), ("target", "1.2.7-1")):
        for data in (nsswitch_text(case, which, version), USER_TEXT):
            masker = collector.Masker()
            for line in data.encode().splitlines(keepends=True):
                assert collector.nsswitch_line(line, masker) == line, line
            assert masker.counts == {}


def test_a_user_file_with_undecodable_bytes_is_not_vouched_for():
    case = with_new_collector(load_case(CASE))
    for which in ("baseline", "target"):
        kept = case["snapshots"][case[which]]["live"]["authselect_text"][USER]
        kept.append("hosts: files \ufffd")
    result = check(case)[NSSWITCH]
    assert result["outcome"] == "not_checked"
