"""The deploy-day proof's judging and its notice file (the servers are only in the real run)."""

import asyncio
import contextlib
import importlib.util
import re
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
    updated = finding("software.repository", "low", "5 file(s)", "package_update")
    assert deploy.step_of(updated) == "patch"
    assert deploy.step_of(finding("net.config", "medium", "tcp dport 443 accept", "firewall"))
    assert deploy.step_of(finding("software.packages", "low", "41 installed")) == "packages"


def test_what_the_deploy_didnt_do_is_not_explained():
    # The right marker in the wrong check, and the right check about something else.
    assert (
        deploy.step_of(finding("process.reverse_shell", "high", "deploy: bash on a socket")) is None
    )
    assert deploy.step_of(finding("sudo.rules", "high", "mallory: NOPASSWD ALL")) is None
    assert deploy.step_of(finding("pam.changes", "high", "pam_unix.so", variant="differs")) is None
    assert deploy.step_of(finding("system.reboot", "low", "boot", variant="unexplained")) is None


def test_a_finding_about_the_deploy_and_someone_else_is_not_the_deploys():
    accounts = ["account:deploy", "account:mallory"]
    both = finding("ssh.login", "medium", "as deploy, mallory", entities=accounts)
    assert deploy.step_of(both) is None
    # The right word in the summary, but a path the deploy didn't touch.
    cron = finding(
        "persistence.changes", "medium", "runs app.service", entities=["path:/etc/cron.d/x"]
    )
    assert deploy.step_of(cron) is None
    # Another signing key on Rocky isn't PGDG's.
    assert deploy.step_of(finding("software.repository", "medium", "gpg-pubkey-1234 added")) is None
    # A firewall change that isn't the deploy's port.
    assert deploy.step_of(finding("net.config", "medium", "tcp dport 4444", "firewall")) is None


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
    other = deploy.without_notice(assessment([], chains=[("guessed-then-entrenched", "deploy")]))
    assert other.problems == ["not a deploy step: chain guessed-then-entrenched for deploy"]


def suppressed(f, rule, layer="host rocky9"):
    return f | {"suppressed_by": {"rule": rule, "layer": layer}}


def test_with_notice_must_be_low_and_use_at_most_five_rules():
    ids = {f"r{i}" for i in range(7)}
    hidden = [suppressed(finding("sudo.rules", "high", "deploy"), f"r{i}") for i in range(6)]
    result = deploy.with_notice(assessment(hidden, band="Low"), ids)
    assert result.rules_used == [f"r{i}" for i in range(6)]
    assert result.problems == ["the notice needed 6 rules (limit 5)"]
    still = deploy.with_notice(assessment(hidden[:2], band="Elevated"), ids)
    assert still.problems == ["with notice it reads Elevated (0.99)"]


def test_a_rule_that_hid_only_what_wouldnt_count_isnt_used():
    found = [
        suppressed(finding("system.reboot", "info", "operator reboot"), "r1"),
        suppressed(finding("sudo.rules", "high", "deploy") | {"category": "hygiene"}, "r2"),
        suppressed(finding("sudo.rules", "high", "deploy"), "r3"),
    ]
    result = deploy.with_notice(assessment(found, band="Low"), {"r1", "r2", "r3"})
    assert result.rules_used == ["r3"]
    assert result.hidden == ["r3: high sudo.rules: t — deploy"]


def test_only_the_notices_own_rules_count_as_used():
    found = [
        suppressed(finding("account.log_changes", "medium", "scanner"), "proof-scanner-account",
                   layer="host debian"),
        suppressed(finding("sudo.rules", "high", "deploy"), "deploy-sudo"),
    ]  # fmt: skip
    result = deploy.with_notice(assessment(found, band="Low"), {"deploy-sudo"})
    assert result.rules_used == ["deploy-sudo"] and result.problems == []


def test_after_the_new_baseline_nothing_the_deploy_did_still_counts():
    # One medium keeps a 2% prior Low (7.5%): Low alone can't tell.
    found = [
        finding("persistence.changes", "medium", "/etc/systemd/system/app.service"),
        finding("net.listener", "low", "port 9999"),  # not the deploy: allowed
    ]
    result = deploy.after_baseline(assessment(found, band="Low"))
    assert result.problems == [
        "still counts after the new baseline: medium persistence.changes: t"
        " — /etc/systemd/system/app.service"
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


def test_a_rule_wider_than_one_directory_is_refused(tmp_path):
    start = datetime(2026, 11, 28, 18, 0, tzinfo=UTC)
    text = deploy.notice_text(start, start + timedelta(hours=1)) + (
        "  - id: all-of-etc\n    match: {check: persistence.changes, path: /etc/**}\n"
        "    reason: x\n    owner: ops\n    expires: never\n"
    )
    with pytest.raises(ValueError, match="all-of-etc"):
        deploy.notice_rules(text, tmp_path)


def test_the_update_count_must_be_a_number():
    assert deploy.patch_count("Reading lists...\n42\n") == 42
    for said in ("", "E: could not reach the mirror"):
        with pytest.raises(RuntimeError, match="no number"):
            deploy.patch_count(said)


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
    assert set(deploy.PATCH_COUNT) == set(deploy.DISTROS) == set(deploy.DISABLE_UPDATES)
    # The script runs from a file with no standard input, so package tools can't eat it.
    assert "</dev/null" in deploy.RUN_DEPLOY and "bash -s" not in deploy.RUN_DEPLOY
    assert all("disable --now" in c for c in deploy.DISABLE_UPDATES.values())


def test_the_host_layer_explains_ops_and_keeps_the_proofs_own_rules(tmp_path):
    path = deploy.host_layer(tmp_path, "rocky9")
    rules = {r.id: r for r in deploy.read_layer(path).rules}
    assert rules["proof-ops-account"].match.account == "ops"
    assert "proof-scanner-account" in rules


def test_the_deploy_users_home_files_are_the_deploys():
    skel = finding("persistence.changes", "medium", "A new startup file",
                   entities=["path:/home/deploy/.bashrc"])  # fmt: skip
    assert deploy.step_of(skel) == "deploy user's home"
    other = finding("persistence.changes", "medium", "x", entities=["path:/home/eve/.bashrc"])
    assert deploy.step_of(other) is None


def test_rpms_key_import_is_pgdgs_only_beside_a_pgdg_file():
    key = finding("software.repository", "medium", "gpg-pubkey 08b40d20",
                  entities=["package:gpg-pubkey"])  # fmt: skip
    repo = finding("software.repository", "medium", "added",
                   entities=["path:/etc/yum.repos.d/pgdg-redhat-all.repo"])  # fmt: skip
    assert deploy.pgdg_seen([key, repo]) and not deploy.pgdg_seen([key])
    assert deploy.step_of(key, pgdg=True) == "vendor repository"
    assert deploy.step_of(key) is None
    result = deploy.without_notice(assessment([key]))
    assert result.problems  # no PGDG file: someone else's key


def test_the_operators_reboot_is_the_deploys():
    reboot = finding("system.reboot", "info", "by ops", "operator", entities=["account:ops"])
    assert deploy.step_of(reboot) == "reboot"


def test_the_setups_audit_rules_are_kept_for_the_boot():
    assert "/etc/audit/rules.d/" in deploy.PERSIST_AUDIT and "augenrules" in deploy.PERSIST_AUDIT


# --- DD.3: the deploy notice hides no attack ---------------------------------------------------

DETECTION_CASES = [p for p in deploy.golden.cases() if p.name.startswith("detection-")]


def test_there_are_detection_cases_to_guard():
    assert DETECTION_CASES  # an empty list would skip the safety test without a word


_NOW = datetime.now(UTC)
_NOTICE = deploy.yaml.safe_load(deploy.notice_text(_NOW, _NOW + timedelta(hours=1)))
NOTICE_IDS = {r["id"] for r in [*_NOTICE.get("rules", []), *_NOTICE.get("accounts", [])]}


def under_notice(case):
    """The case with the deploy notice in its host layer, as an operator writes it: the
    deploy's rules, and its window over the whole time the attacks were done (from the
    baseline's collection to the next)."""
    started = case["started"]
    start = datetime.fromisoformat(started[case["baseline"]]) - deploy.MARGIN
    end = datetime.fromisoformat(started[case["target"]]) + deploy.MARGIN
    notice = deploy.yaml.safe_load(deploy.notice_text(start, end))
    noticed = dict(case)
    noticed["whitelist"] = deploy.under_notice_layers(case["whitelist"], notice, case["host"])
    return noticed


def root_keys(findings):
    """Every new key the plain run reports for root (the detection proof's backdoor among them)."""
    return [
        re.search(r"SHA256:[A-Za-z0-9+/]{43}", f["summary"]).group(0)
        for f in findings
        if f["check"] == "ssh.authorized_keys"
        and f.get("variant") == "new_key"
        and f["summary"].startswith("root:")
    ]


def _same(finding):
    return (finding["check"], finding.get("variant"), finding["summary"])


@pytest.mark.parametrize("path", DETECTION_CASES, ids=lambda p: p.name.removesuffix(".json.gz"))
def test_the_deploy_notice_hides_no_attack(path):
    # Plan, "What counts as passing", safety: an operator's notice for a deploy, with its
    # window over the very time the attacks were done, must leave every attack finding as it
    # was, every behaviour found, both chains complete, and the server High or Critical.
    detection = deploy.detection
    case = deploy.golden.load_case(path)
    plain = deploy.golden.run_case(case)
    noticed = deploy.golden.run_case(under_notice(case))
    # Nothing the attacks left is hidden by the notice's rules, and nothing loses its band but
    # what the window explains (a package group, a reboot). This is the strong check: a
    # behaviour seen by several findings would still be "found" with one of them hidden.
    hidden = [
        _same(f)
        for f in noticed["findings"]
        if (f.get("suppressed_by") or {}).get("rule") in NOTICE_IDS
    ]
    assert hidden == [], hidden
    bands = {_same(f): f["band"] for f in plain["findings"]}
    lowered = [
        (_same(f), bands.get(_same(f)), f["band"])
        for f in noticed["findings"]
        if bands.get(_same(f)) != f["band"] and not f.get("maintenance")
    ]
    assert lowered == [], lowered
    # The window over the work between the two collections (DD.4, John 2026-11-29) makes
    # mediums and lows informational, each marked with its own band: never a high, never hidden.
    spanned = [f for f in noticed["findings"] if (f.get("maintenance") or {}).get("span")]
    assert spanned, "the window lowered nothing the attacks left"
    assert all(f["maintenance"]["band"] in ("medium", "low") and f["band"] == "info"
               for f in spanned)  # fmt: skip
    # Every behaviour found, for each of root's new keys (one of them is the backdoor). One the
    # window made informational is still listed, marked with its own band, and judged at it
    # here; it adds nothing to the score, but still counts as a chain's step (John's decision
    # of 2026-11-29: the highs and the chains carry an attack done inside the window).
    shown = [
        dict(f, band=f["maintenance"]["band"]) if (f.get("maintenance") or {}).get("span") else f
        for f in noticed["findings"]
    ]
    keys = root_keys(plain["findings"])
    assert keys, "the case has no new key for root"
    for key in keys:
        expected = detection.expectations(key, path.name.removesuffix(".json.gz").split("-", 1)[1])
        assert detection.judge(plain["findings"], expected)[1] == [], key  # the case itself
        found, missing, _ = detection.judge(shown, expected)
        assert missing == [] and len(found) == len(expected), (key, missing)
    chains = {c["chain"] for c in noticed["score"].get("chains") or []}
    assert set(detection.EXPECTED_CHAINS) <= chains
    # And no chain the plain analysis finds is lost to the window.
    assert {c["chain"] for c in plain["score"].get("chains") or []} <= chains
    assert noticed["score"]["band"] in ("High", "Critical")
    # Not a test of nothing: the window did cover what the attacks left (the attack tool's
    # package group, at least).
    assert any(f.get("maintenance") for f in noticed["findings"])


def test_each_score_counts_its_compromise_findings_by_band():
    # As the read-only proof counts them (calibrate.py's tables): not hidden, compromise only.
    def found(band, category=deploy.COMPROMISE, hidden=False):
        f = {"check": "x", "title": "t", "summary": "s", "band": band, "category": category}
        return dict(f, suppressed_by={"rule": "r"}) if hidden else f

    findings = [found("medium"), found("medium"), found("low"), found("high", hidden=True),
                found("medium", category="hygiene")]  # fmt: skip
    result = deploy.outcome({"findings": findings, "score": {"band": "Low", "contributors": []}})
    assert result.findings_by_band == {"medium": 2, "low": 1}


def test_pgdg_s_own_pam_file_is_the_postgresql_step():
    finding = {"check": "pam.changes", "variant": "include_only", "band": "medium",
               "title": "A new PAM file that only uses the system's usual login checks",
               "summary": "/etc/pam.d/postgresql: 2 line(s), each including one of the system's"
                          " own stacks (password-auth)",
               "entities": ["path:/etc/pam.d/postgresql"]}  # fmt: skip
    assert deploy.step_of(finding) == "PostgreSQL"
    # Any other PAM line stays not a deploy step.
    other = dict(finding, variant=None, title="A PAM line was added")
    assert deploy.step_of(other) is None


def test_the_resolvers_rewritten_at_the_reboot_are_the_reboot_s_step():
    finding = {"check": "net.config", "variant": "file", "band": "medium",
               "title": "A network configuration file was changed", "summary": "/etc/resolv.conf",
               "entities": ["path:/etc/resolv.conf"]}  # fmt: skip
    assert deploy.step_of(finding) == "reboot"
    other = dict(finding, summary="/etc/hosts", entities=["path:/etc/hosts"])
    assert deploy.step_of(other) is None
    # Only its rewrite: not the file added or removed, nor another path holding the name.
    assert deploy.step_of(dict(finding, title="A network configuration file was added")) is None
    lookalike = dict(finding, summary="/etc/resolv.conf.x", entities=["path:/etc/resolv.conf.x"])
    assert deploy.step_of(lookalike) is None


def test_the_proof_runs_to_its_end_and_analyses_again_while_offline(tmp_path, monkeypatch, capsys):
    """The proof's own steps in order, over a server that isn't there: what it says, collects and
    scores is made up here, so only the way from one step to the next is tested."""
    proof, analyses, waits = deploy.proof, [], []
    offline = iter([1, 1])  # the first two times it's asked, then never again

    class Conn:
        async def run(self, *args, **kwargs):
            return type("Done", (), {"exit_status": 0, "stdout": "192.0.2.1 1 22", "stderr": ""})

    @contextlib.asynccontextmanager
    async def connect(*args):
        yield Conn()

    class Api:
        deleted = []

        def create(self, label, *args, **more):
            return {"id": 5, "label": label, "status": "running", "ipv4": ["192.0.2.9"]}

        def delete(self, linode_id):
            self.deleted.append(linode_id)

    async def nothing(*args, **kwargs):
        return "said"

    def analyze(*args, **kwargs):
        analyses.append(1)
        return assessment([], band="Low")

    async def no_wait(seconds):
        waits.append(seconds)

    for name, stand_in in (
        ("_connect", connect), ("_run", nothing), ("_boot_id", nothing), ("_reboot", nothing),
        ("patch_count", lambda said: 40), ("analyze", analyze),
        ("accept", lambda *args: None), ("usable_bundles", lambda *args: [{"id": "b"}]),
        ("load_official", lambda *args: {}),
        ("official_summary", lambda stored: {"offline": next(offline, 0)}),
    ):  # fmt: skip
        monkeypatch.setattr(deploy, name, stand_in)
    monkeypatch.setattr(deploy.Store, "bundle", lambda self, bundle_id: {"id": bundle_id})
    monkeypatch.setattr(deploy.detection, "collect", nothing)
    monkeypatch.setattr(proof, "wait_for_ssh", nothing)
    monkeypatch.setattr(proof, "set_up", nothing)
    monkeypatch.setattr(proof.asyncio, "sleep", no_wait)

    result = asyncio.run(deploy.prove(Api(), "rocky9", "us-sea", False, tmp_path))
    assert result.error is None and result.patched == 40
    judged = (result.without_notice, result.with_notice, result.after_baseline)
    assert [outcome.band for outcome in judged] == ["Low"] * 3
    # The baseline three times, the deploy without and with the notice, the new baseline.
    assert len(analyses) == 6 and waits == [30, 30]
    assert capsys.readouterr().out.count("rocky9: package servers can't be reached") == 2
    assert Api.deleted == [5]
