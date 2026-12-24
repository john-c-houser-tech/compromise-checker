"""MITRE ATT&CK IDs for findings (checker/attack.py, plans/attack-ids-plan-2026-12-11.md)."""

import ast
import importlib.util
import json
import re
from pathlib import Path

import pytest

from checker import attack
from checker.checks import COMPROMISE, EXPOSURE, HYGIENE, load_checks

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("attack_names", ROOT / "scripts" / "attack_names.py")
names_script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(names_script)

ID = re.compile(r"T[0-9]{4}(\.[0-9]{3})?")
PLACES = attack.PLACES


def _lists(listed):
    return [listed] if isinstance(listed, tuple) else list(listed.values())


def test_every_check_has_a_decision_and_only_real_checks_are_named():
    checks = load_checks()
    assert set(attack.COMPROMISE_TECHNIQUES) == set(checks), "add the new check to the mapping"
    assert set(attack.EXPOSURE_TECHNIQUES) <= set(checks)
    for table in (attack.COMPROMISE_TECHNIQUES, attack.EXPOSURE_TECHNIQUES):
        for check, listed in table.items():
            if isinstance(listed, dict):
                assert set(listed) - {"*"} <= set(checks[check].variants), check
                if "*" not in listed:  # then every kind the check declares is named
                    assert set(listed) == set(checks[check].variants), check


def test_every_check_that_raises_an_exposure_has_a_decision_for_it():
    raising = set()
    for path in (ROOT / "checker" / "checks").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "Finding":
                if any(isinstance(a, ast.Name) and a.id == "EXPOSURE" for a in node.args):
                    raising.add(ast.literal_eval(node.args[0]))
    assert raising == {"files.web", "mail.relay", "pack.exposure"}
    assert raising <= set(attack.EXPOSURE_TECHNIQUES)


def test_ids_are_well_formed_few_and_without_repeats():
    for table in (attack.COMPROMISE_TECHNIQUES, attack.EXPOSURE_TECHNIQUES):
        for check, listed in table.items():
            for ids in _lists(listed):
                assert len(ids) <= attack.MOST, check
                assert len(set(ids)) == len(ids), check
                assert all(ID.fullmatch(technique) for technique in ids), check


def test_the_names_file_holds_every_technique_a_server_can_show():
    """Every one the mapping uses, and the rest of a server's (decision 9), for packs."""
    held = attack.names()["techniques"]
    assert attack.all_ids() <= set(held), "run scripts/attack_names.py"
    assert len(held) > 400  # all of them, not only the mapping's
    assert {"T1190", "T1068", "T1203"} <= set(held)  # packs' usual: none in the mapping
    assert attack.names()["attack_version"] == "20.1"
    for technique, known in held.items():
        assert known["name"] and known["tactics"], technique
        assert PLACES & set(known["platforms"]), technique


def test_the_names_are_downloaded_only_over_https(monkeypatch):
    """Through the pack puller's opener, which refuses a redirect to plain HTTP: nothing else
    vouches for this file."""
    asked = []

    class Opener:
        def open(self, url, timeout):
            asked.append(url)
            raise OSError("offline")

    monkeypatch.setattr(names_script, "opener", Opener)
    monkeypatch.setattr("sys.argv", ["attack_names.py"])
    with pytest.raises(OSError, match="offline"):
        names_script.main()
    assert len(asked) == 1 and asked[0].startswith("https://")


def test_hygiene_gets_none_and_exposures_only_where_one_fits():
    for check in load_checks():
        assert attack.techniques(check, HYGIENE) == []
        assert attack.techniques(check, HYGIENE, "new") == []
    assert attack.techniques("files.web", EXPOSURE) == ["T1552.001"]
    assert attack.techniques("files.web", COMPROMISE, "new_script") == ["T1505.003"]
    assert attack.techniques("files.web", COMPROMISE, "link") == []
    assert attack.techniques("package.changed", COMPROMISE, "program") == ["T1554"]
    assert attack.techniques("package.changed", COMPROMISE, "file") == []
    assert attack.techniques("sshd.config", COMPROMISE, "keys") == ["T1098.004"]
    assert attack.techniques("sshd.config", COMPROMISE, "other") == []
    assert attack.techniques("persistence.homes", COMPROMISE, "linger") == []
    assert attack.techniques("persistence.homes", COMPROMISE, "unit") == ["T1543.002"]
    assert attack.techniques("mail.relay", EXPOSURE, "open_relay") == []
    assert attack.techniques("pack.exposure", EXPOSURE, "vulnerable") == []
    assert attack.techniques("sudo.rules", EXPOSURE) == []  # no exposure listed for it


def test_informational_findings_get_none():
    assert attack.techniques("ssh.authorized_keys", COMPROMISE, "new_key", "high") == ["T1098.004"]
    assert attack.techniques("ssh.authorized_keys", COMPROMISE, "new_key", "info") == []
    assert attack.techniques("files.web", EXPOSURE, None, "info") == []


def test_variants_pick_their_own_and_the_rest_fall_back():
    assert attack.techniques("account.changes", COMPROMISE, "new") == ["T1136.001"]
    assert attack.techniques("account.changes", COMPROMISE, "removed") == ["T1531"]
    assert attack.techniques("account.changes", COMPROMISE) == ["T1098"]
    assert attack.techniques("history.disabled", COMPROMISE, "emptied") == ["T1070.003"]
    assert attack.techniques("history.disabled", COMPROMISE, "link") == ["T1690"]
    # A change the system's own packages explain is no sign of anyone.
    assert attack.techniques("pam.changes", COMPROMISE, "official_update") == []
    assert attack.techniques("pam.changes", COMPROMISE, "package_exec") == []
    assert attack.techniques("pam.changes", COMPROMISE, "added") == ["T1556.003"]
    assert attack.techniques("persistence.changes", COMPROMISE, "skel_copy") == []
    assert attack.techniques("persistence.changes", COMPROMISE, "cron") == ["T1053.003"]
    assert attack.techniques("persistence.changes", COMPROMISE, "at") == ["T1053.002"]
    assert attack.techniques("persistence.changes", COMPROMISE, "loader") == ["T1574.006"]
    assert attack.techniques("kernel.taint", COMPROMISE, "flags") == []
    assert attack.techniques("files.privileged", COMPROMISE, "device") == []
    assert attack.techniques("files.privileged", COMPROMISE) == ["T1548.001"]
    assert attack.techniques("persistence.changes", COMPROMISE, "hooks") == [
        "T1546.016",
        "T1546.017",
    ]
    assert attack.techniques("account.password", COMPROMISE, "sudo_denied") == ["T1548.003"]
    assert attack.techniques("process.executable", COMPROMISE, "memory") == ["T1620"]
    assert attack.techniques("process.executable", COMPROMISE, "deleted") == ["T1070.004"]
    assert attack.techniques("no.such_check", COMPROMISE) == []


def test_every_golden_finding_gets_ids_it_can_show():
    for path in sorted((ROOT / "tests" / "golden").glob("*.json")):
        report = json.loads(path.read_text())
        for finding in report.get("findings", []) if isinstance(report, dict) else []:
            ids = attack.techniques(
                finding["check"], finding["category"], finding.get("variant"), finding["band"]
            )
            if finding["category"] == HYGIENE:
                assert ids == []
            for technique in ids:
                assert attack.describe(technique)["name"] != technique


def test_golden_findings_get_the_techniques_they_show():
    seen = {}
    for path in sorted((ROOT / "tests" / "golden").glob("*.expected.json")):
        for finding in json.loads(path.read_text())["findings"]:
            key = (finding["check"], finding["category"], finding.get("variant"), finding["band"])
            seen[key] = attack.techniques(*key)
    assert seen[("ssh.authorized_keys", COMPROMISE, "new_key", "high")] == ["T1098.004"]
    assert seen[("web.exploit", COMPROMISE, "refused", "info")] == []
    assert seen[("persistence.changes", COMPROMISE, "hooks", "medium")] == [
        "T1546.016",
        "T1546.017",
    ]
    assert all(ids == [] for (_, category, _, band), ids in seen.items() if category == HYGIENE)
    assert all(ids == [] for (_, _, _, band), ids in seen.items() if band == "info")


def test_describe_names_a_sub_technique_with_its_parent_and_links_to_it():
    described = attack.describe("T1098.004")
    assert described["name"] == "Account Manipulation: SSH Authorized Keys"
    assert described["url"] == "https://attack.mitre.org/techniques/T1098/004/"
    assert "Persistence" in described["tactics"]
    assert attack.describe("T1529")["url"] == "https://attack.mitre.org/techniques/T1529/"


def _pattern(ref, technique, name, **extra):
    return {
        "type": "attack-pattern",
        "id": ref,
        "name": name,
        "external_references": [{"source_name": "mitre-attack", "external_id": technique}],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "stealth"}],
        "x_mitre_platforms": ["Linux"],
        **extra,
    }


def test_the_script_refuses_a_revoked_missing_or_deprecated_technique_and_names_its_successor():
    bundle = {
        "objects": [
            _pattern("a", "T1562", "Impair Defenses", revoked=True),
            _pattern("b", "T1685", "Disable or Modify Tools"),
            _pattern("c", "T1070", "Indicator Removal", x_mitre_deprecated=True),
            _pattern("d", "T1098", "Account Manipulation"),
            _pattern("e", "T1098.004", "SSH Authorized Keys"),
            {
                "type": "relationship",
                "relationship_type": "revoked-by",
                "source_ref": "a",
                "target_ref": "b",
            },
        ]
    }
    written, problems = names_script.techniques_from(
        bundle, {"T1562", "T1070", "T9999", "T1098.004"}
    )
    assert written == {
        "T1098.004": {
            "name": "Account Manipulation: SSH Authorized Keys",
            "tactics": ["stealth"],
            "platforms": ["Linux"],
        }
    }
    assert problems == [
        "T1070 Indicator Removal is deprecated",
        "T1562 Impair Defenses is revoked; replaced by T1685 Disable or Modify Tools",
        "T9999 isn't in this release",
    ]


def test_the_script_refuses_a_sub_technique_whose_parent_is_gone_and_reads_the_release():
    bundle = {
        "objects": [
            {"type": "x-mitre-collection", "x_mitre_version": "20.1"},
            {"type": "x-mitre-tactic", "x_mitre_shortname": "stealth", "name": "Stealth"},
            _pattern("a", "T1562", "Impair Defenses", revoked=True),
            _pattern("b", "T1562.001", "Disable or Modify Tools"),
            _pattern("c", "T1070.004", "File Deletion"),
        ]
    }
    written, problems = names_script.techniques_from(bundle, {"T1562.001", "T1070.004"})
    assert written == {}
    assert problems == [
        "T1070.004's parent isn't in this release",
        "T1562.001's parent T1562 Impair Defenses is revoked",
    ]
    assert names_script.release_of(bundle) == "20.1"
    assert names_script.tactic_names(bundle) == {"stealth": "Stealth"}


@pytest.mark.parametrize("category", [COMPROMISE, EXPOSURE, HYGIENE])
def test_the_answer_is_a_fresh_list(category):
    first = attack.techniques("kernel.taint", category)
    first.append("T0000")
    assert "T0000" not in attack.techniques("kernel.taint", category)


def test_shown_describes_ids_and_drops_what_isnt_one():
    # Not an ID, digits that aren't ASCII, an ID the names file doesn't hold: left out.
    shown = attack.shown(["T1098.004", "javascript:alert(1)", 7, "T1", "T\u0661234", "T9999"])
    assert shown == [
        {
            "id": "T1098.004",
            "name": "Account Manipulation: SSH Authorized Keys",
            "tactics": ["Persistence", "Privilege Escalation"],
            "url": "https://attack.mitre.org/techniques/T1098/004/",
        }
    ]
    assert attack.shown(None) == [] and attack.shown("T1098") == []


def test_the_docs_table_is_the_mapping():
    """docs/checks.md's table is what the mapping makes (`scripts/attack_names.py --docs`)."""
    doc = (Path(__file__).resolve().parents[1] / "docs" / "checks.md").read_text()
    assert attack.docs_table() in doc
    for technique in attack.all_ids():
        assert attack.describe(technique)["url"] in doc


def test_the_docs_table_names_every_check_once_and_its_other_kinds():
    table = attack.docs_table()
    for check, listed in attack.COMPROMISE_TECHNIQUES.items():
        # pack.exposure's findings are all exposures: it has only the exposure row.
        assert table.count(f"| `{check}` |") == (check != "pack.exposure"), check
        if isinstance(listed, dict) and "*" in listed and len(listed) > 1:
            assert "any other" in table


def test_a_check_with_only_a_default_kind_still_has_its_name(monkeypatch):
    monkeypatch.setattr(attack, "COMPROMISE_TECHNIQUES", {"x.only": {"*": ("T1105",)}})
    assert "| `x.only` |  | [T1105]" in attack.docs_table()


def test_the_script_refuses_docs_without_their_markers(tmp_path, monkeypatch):
    script = names_script
    doc = tmp_path / "checks.md"
    monkeypatch.setattr(script, "DOCS", doc)
    monkeypatch.setattr(script, "ROOT", tmp_path)
    doc.write_text("# Checks\n")
    assert "marker lines once" in script.docs_markers()
    doc.write_text(f"{attack.DOCS_END}\n{attack.DOCS_START}\n")
    assert "wrong way round" in script.docs_markers()
    doc.write_text(f"a\n{attack.DOCS_START}\nold\n{attack.DOCS_END}\nb\n")
    assert script.docs_markers() is None
    script.write_docs()
    assert doc.read_text() == f"a\n{attack.docs_table()}\nb\n"
