"""The Apache pack proof's planning and judging (the servers are only in the real run)."""

import importlib.util
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from checker.checks import COMPROMISE, EXPOSURE

HERE = Path(__file__).parent / "integration"
sys.path.insert(0, str(HERE))  # it imports readonly_proof beside it
_spec = importlib.util.spec_from_file_location("apache_proof", HERE / "apache_proof.py")
ap = importlib.util.module_from_spec(_spec)
sys.modules["apache_proof"] = ap
_spec.loader.exec_module(ap)


def finding(check, band, *entities, category=COMPROMISE, **more):
    return {"check": check, "band": band, "category": category, "summary": "",
            "entities": list(entities), **more}  # fmt: skip


NOW = datetime(2026, 12, 23, 12, tzinfo=UTC)


def seen(*findings, status="vulnerable", share=1.0, until=None, variants=("vulnerable",),
         raised=0.0198, log_odds=0.0, gaps=(), requests=2, at=NOW):  # fmt: skip
    return ap.facts(
        {
            "exposures": [
                {"pack": ap.PACK_ID, "status": status, "share": share, "exposed_until": until}
            ],
            "findings": [
                *findings,
                *(finding("pack.exposure", "low", variant=v) for v in variants),
            ],
            "score": {"prior": 0.01, "raised_prior": raised, "log_odds": log_odds},
            "coverage": {"gaps": ["another check's", *gaps]},
        },
        {ap.NETWORK: {"2xx": requests}},
        at,
    )


JOB = finding("web.worker_child", "medium", "program:python3.12", variant="live",
              likelihood_ratio=10, raised_by_pack="apache-2024-07 v1 (worker-child)")  # fmt: skip
SHELL = finding("web.worker_child", "high", "program:dash", variant="live") | {
    "summary": f"dash (pid 5, www-data), parent ?: sh -c {ap.LEFT}"
}
FILE = finding("files.web", "high", f"path:{ap.SHELL}")
SECOND = finding("files.web", "high", f"path:{ap.HIDDEN}")
HIT = finding("web.new_script_hit", "high", f"path:{ap.SHELL}")
HIDDEN_HIT = finding("web.new_script_hit", "high", f"path:{ap.HIDDEN}")
ATTACK = (SHELL, FILE, SECOND, HIT)
GAP = f"pack {ap.PACK_ID} v1: detection new-script-hit: web.new_script_hit skipped"
JUDGED = "the pack's detections could all be judged"


def vulnerable(*findings, **how):
    return ap.claims_vulnerable(seen(*findings, **how), 2)


def job(*findings, weight=10, **how):
    return ap.claims_job(seen(*findings, **how), weight)


def attack(*findings, **how):
    return ap.claims_attack(seen(*findings, **({"log_odds": 9} | how)), seen(JOB, log_odds=5))


def fixed(**how):
    return ap.claims_fixed(seen(**({"status": "fixed", "variants": ["stale_code"]} | how)))


def restarted(*findings, **how):
    given = {"status": "fixed", "variants": ["was_exposed"], "until": NOW.isoformat()}
    before = seen(at=NOW - timedelta(minutes=5))
    return ap.claims_restarted(seen(*findings, **(given | how)), before)


def test_what_should_pass_passes():
    explained = FILE | {"suppressed_by": "rule"}
    exposure = finding("files.web", "medium", "path:/x/.env", category=EXPOSURE)
    for claims in (
        vulnerable(explained, exposure), job(JOB), attack(*ATTACK), fixed(), restarted(FILE, HIT),
    ):  # fmt: skip
        assert [claim for claim, held in claims if not held] == []


def weighed(weight):
    return JOB | {"likelihood_ratio": weight}


# Each claim, and one thing wrong that only it notices.
WRONG = [
    (vulnerable(status="fixed"), "reads vulnerable"),
    (vulnerable(share=0.5), "exposed for all of the window"),
    (vulnerable(variants=[]), "the package is a finding"),
    (vulnerable(raised=0.0104), "the prior is raised as the pack says"),
    (vulnerable(raised=None), "the prior is raised as the pack says"),
    (vulnerable(FILE), "none of the pack's signs shows"),
    (job(JOB | {"variant": "history"}), "the running job is a finding"),
    (job(weighed(4)), "raised to the pack's weight, no further"),
    (job(weighed(20)), "raised to the pack's weight, no further"),
    (job(weighed(50), weight=50), "raised to the pack's weight, no further"),
    (job(JOB | {"raised_by_pack": None}), "and says which pack raised it"),
    (job(JOB, FILE), "nothing else is taken for a sign"),
    (job(JOB, gaps=[GAP]), JUDGED),
    (attack(SHELL | {"variant": "history"}, *ATTACK[1:]), "the shell left running is a finding"),
    (attack(SHELL | {"summary": "sh"}, *ATTACK[1:]), "the shell left running is a finding"),
    (attack(SHELL, SECOND, HIT), "the uploaded script is a finding"),
    (attack(SHELL, FILE, SECOND), "the request it answered is a finding"),
    (attack(SHELL, FILE | {"band": "medium"}, SECOND, HIT), "each is weighed high"),
    (attack(SHELL, FILE, HIT), "the second script is a finding"),
    (attack(*ATTACK, requests=1),
     "the two log lines were read, and not kept as a script's requests"),
    (attack(SHELL, FILE | {"band": "critical"}, SECOND, HIT), "each is weighed high"),
    (attack(*ATTACK, HIDDEN_HIT), "known limit: a request with %3F isn't matched to its script"),
    (attack(*ATTACK, log_odds=5), "the score is higher than with the job alone"),
    (attack(*ATTACK, gaps=[GAP]), JUDGED),
    (fixed(status="vulnerable"), "reads fixed"),
    (fixed(variants=["stale_code", "vulnerable"]), "no longer vulnerable"),
    (fixed(variants=[]), "the old Apache still running is a finding"),
    (fixed(until=NOW.isoformat()), "still counted as exposed"),
    (restarted(FILE, HIT, status="vulnerable"), "reads fixed"),
    (restarted(FILE, HIT, variants=["was_exposed", "stale_code"]), "the old Apache is gone"),
    (restarted(FILE, HIT, until=None), "the exposure ended after the attack"),
    (restarted(FILE, HIT, until="2024-07-01T00:00:00+00:00"),
     "the exposure ended after the attack"),
    (restarted(FILE, HIT, until=(NOW + timedelta(hours=1)).isoformat()),
     "the exposure ended after the attack"),
    (restarted(FILE, HIT, variants=[]), "was exposed is said"),
    (restarted(HIT), "the uploaded script is still a finding"),
    (restarted(FILE), "and the request it answered"),
]  # fmt: skip


@pytest.mark.parametrize(("claims", "noticed"), WRONG)
def test_each_claim_notices_what_only_it_says(claims, noticed):
    assert [claim for claim, held in claims if not held] == [noticed]


def test_every_claim_has_a_wrong_to_notice():
    made = [vulnerable(), job(), attack(), fixed(), restarted()]
    assert {claim for claims in made for claim, _ in claims} == {n for _, n in WRONG}


def test_nothing_found_proves_nothing():
    assert sum(not held for _, held in job()) == 3
    assert ("each is weighed high", False) in attack()


@pytest.mark.parametrize("name", ap.SCENARIOS)
def test_the_server_scripts_are_filled_in_and_parse(name):
    s = ap.SCENARIOS[name]
    for script in (s.install + ap.SITE, ap.JOB, ap.JOB_DONE + ap.ATTACK, s.fix):
        filled = ap.fill(script, s)
        assert "@" not in filled
        subprocess.run(["/bin/bash", "-n"], input=filled, text=True, check=True)
