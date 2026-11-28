"""The deploy-day proof's judging and its notice file (the servers are only in the real run)."""

import importlib.util
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

HERE = Path(__file__).parent / "integration"
sys.path.insert(0, str(HERE))  # it imports the other proofs beside it
_spec = importlib.util.spec_from_file_location("deploy_day_proof", HERE / "deploy_day_proof.py")
deploy = importlib.util.module_from_spec(_spec)
sys.modules["deploy_day_proof"] = deploy
_spec.loader.exec_module(deploy)

COMPROMISE = deploy.COMPROMISE


def finding(check, band, summary, variant=None, entities=(), **extra):
    return {
        "check": check, "band": band, "title": "t", "summary": summary, "variant": variant,
        "entities": list(entities), "category": COMPROMISE, **extra,
    }  # fmt: skip


RATIO = {"low": 1.5, "medium": 4, "high": 20, "critical": 100}


def assessment(findings, band="Critical", chains=()):
    """An assessment whose contributors are every finding (in order), then the chains."""
    contributors = [
        {"finding": i, "check": f["check"], "ratio": RATIO[f["band"]], "contribution": 1.0}
        for i, f in enumerate(findings)
        if not f.get("suppressed_by")
    ] + [
        {"finding": None, "check": f"chain:{name}", "ratio": 5, "contribution": 1.6,
         "chain": {"chain": name, "account": account}}
        for name, account in chains
    ]  # fmt: skip
    return {
        "findings": findings,
        "score": {"probability": 0.99, "band": band, "contributors": contributors},
    }


def test_each_deploy_step_explains_its_findings():
    assert deploy.step_of(finding("sudo.rules", "high", "deploy: NOPASSWD")) == "deploy user"
    assert deploy.step_of(finding("ssh.authorized_keys", "high", "k", entities=["account:deploy"]))
    assert deploy.step_of(finding("account.log_changes", "low", "appsvc created")) == (
        "service account"
    )
    assert deploy.step_of(
        finding("persistence.changes", "medium", "/etc/systemd/system/app.service")
    )
    assert deploy.step_of(finding("software.repository", "medium", "/etc/yum.repos.d/pgdg.repo"))
    assert deploy.step_of(finding("net.config", "medium", "rules", variant="firewall"))
    assert deploy.step_of(finding("software.packages", "low", "41 installed")) == "packages"


def test_what_the_deploy_didnt_do_is_not_explained():
    # The right marker in the wrong check, and the right check about something else.
    assert (
        deploy.step_of(finding("process.reverse_shell", "high", "deploy: bash on a socket")) is None
    )
    assert deploy.step_of(finding("sudo.rules", "high", "mallory: NOPASSWD ALL")) is None
    assert deploy.step_of(finding("pam.changes", "high", "pam_unix.so", variant="differs")) is None
    assert deploy.step_of(finding("system.reboot", "low", "boot", variant="unexplained")) is None


def test_without_notice_any_score_passes_if_the_deploy_drives_it():
    found = [
        finding("sudo.rules", "high", "deploy: NOPASSWD"),
        finding("net.listener", "low", "a new port: 9999"),  # unexplained, but only low
    ]
    result = deploy.without_notice(assessment(found, chains=[("new-account-escalated-used",
                                                              "deploy")]))  # fmt: skip
    assert result.band == "Critical" and result.problems == []
    assert any("NOT A DEPLOY STEP" in line for line in result.counted)


def test_without_notice_a_strong_finding_from_elsewhere_fails():
    found = [finding("sudo.rules", "high", "deploy: x"), finding("ssh.login", "medium", "root")]
    result = deploy.without_notice(assessment(found))
    assert result.problems == ["not a deploy step: medium ssh.login: t — root"]


def test_a_chain_for_another_account_is_not_the_deploy():
    result = deploy.without_notice(assessment([], chains=[("new-account-escalated-used", "eve")]))
    assert result.problems == ["not a deploy step: chain new-account-escalated-used for eve"]


def suppressed(f, rule, layer="global"):
    return f | {"suppressed_by": {"rule": rule, "layer": layer}}


def test_with_notice_must_be_low_and_use_at_most_five_rules():
    ids = {f"r{i}" for i in range(7)}
    hidden = [suppressed(finding("sudo.rules", "high", "deploy"), f"r{i}") for i in range(6)]
    result = deploy.with_notice(assessment(hidden, band="Low"), ids)
    assert result.rules_used == [f"r{i}" for i in range(6)]
    assert result.problems == ["the notice needed 6 rules (limit 5)"]
    still = deploy.with_notice(assessment(hidden[:2], band="Elevated"), ids)
    assert still.problems == ["with notice it reads Elevated (0.99)"]


def test_only_the_notices_own_rules_count_as_used():
    found = [
        suppressed(finding("account.log_changes", "medium", "scanner"), "proof-scanner-account",
                   layer="host debian"),
        suppressed(finding("sudo.rules", "high", "deploy"), "deploy-sudo"),
    ]  # fmt: skip
    result = deploy.with_notice(assessment(found, band="Low"), {"deploy-sudo"})
    assert result.rules_used == ["deploy-sudo"] and result.problems == []


def test_after_the_new_baseline_nothing_about_the_deploy_is_new():
    found = [
        finding("sudo.rules", "high", "deploy: x", new=True),
        finding("net.listener", "low", "port 9999", new=True),  # new, but not the deploy
    ]
    result = deploy.after_baseline(assessment(found, band="Low"))
    assert result.problems == [
        "shown as new after the new baseline: high sudo.rules: t — deploy: x"
    ]
    assert deploy.after_baseline(assessment([], band="Elevated")).problems == [
        "after the new baseline it reads Elevated"
    ]


def test_the_notice_file_is_a_valid_layer_with_one_window_and_narrow_rules(tmp_path):
    start = datetime(2026, 11, 28, 18, 0, tzinfo=UTC)
    text = deploy.notice_text(start, start + timedelta(hours=1))
    assert "{start}" not in text and "{end}" not in text
    ids, windows = deploy.notice_rules(text, tmp_path)
    assert windows == 1 and "deploy-sudo" in ids


def test_a_broad_rule_in_the_notice_is_refused(tmp_path):
    start = datetime(2026, 11, 28, 18, 0, tzinfo=UTC)
    text = deploy.notice_text(start, start + timedelta(hours=1)) + (
        "  - id: everything\n    match: {check: sudo.rules}\n    broad: true\n"
        "    reason: x\n    owner: ops\n    expires: never\n"
    )
    with pytest.raises(ValueError, match="narrow"):
        deploy.notice_rules(text, tmp_path)


def test_too_few_updates_make_the_run_inconclusive():
    o = deploy.Outcome(0.01, "Low")
    r = deploy.Result("rocky9", patched=3, without_notice=o, with_notice=o, after_baseline=o)
    r.judge()
    assert not r.passed and "moved 3 packages" in r.inconclusive
    r.patched = 40
    r.inconclusive = None
    r.judge()
    assert r.passed


def test_a_missing_part_never_passes():
    o = deploy.Outcome(0.01, "Low")
    r = deploy.Result("rocky9", patched=40, without_notice=o, with_notice=o)
    r.judge()
    assert not r.passed


def test_the_scripts_take_their_keys_and_say_which_step_failed():
    assert "{ops_key}" in deploy.OPS_SETUP and "{deploy_key}" in deploy.DEPLOY
    assert deploy.DEPLOY.count("|| fail ") >= 15
    assert set(deploy.PATCH_COUNT) == set(deploy.DISTROS)


def test_the_host_layer_explains_ops_and_keeps_the_proofs_own_rules(tmp_path):
    path = deploy.host_layer(tmp_path, "rocky9")
    rules = {r.id: r for r in deploy.read_layer(path).rules}
    assert rules["proof-ops-account"].match.account == "ops"
    assert "proof-scanner-account" in rules
