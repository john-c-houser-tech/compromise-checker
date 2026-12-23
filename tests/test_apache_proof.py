"""The Apache pack proof's planning and judging (the servers are only in the real run)."""

import importlib.util
import subprocess
import sys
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


def seen(*findings, status="vulnerable", probability=0.5, until=None, variants=()):
    return ap.facts(
        {
            "exposures": [{"pack": ap.PACK_ID, "status": status, "exposed_until": until}],
            "findings": [
                *findings,
                *(finding("pack.exposure", "low", variant=v) for v in variants),
            ],
            "score": {"probability": probability, "prior": 0.01, "raised_prior": 0.02},
        }
    )


def failed(claims):
    return [claim for claim, held in claims if not held]


JOB = finding("web.worker_child", "medium", "program:python3.12",
              likelihood_ratio=10, raised_by_pack="apache-2024-07 v1 (worker-child)")  # fmt: skip
ATTACK = (
    finding("web.worker_child", "high", "program:dash"),
    finding("files.web", "high", f"path:{ap.SHELL}"),
    finding("files.web", "high", f"path:{ap.HIDDEN}"),
    finding("web.new_script_hit", "high", f"path:{ap.SHELL}"),
)


def test_what_should_pass_passes():
    clean = seen(variants=["vulnerable"])
    assert failed(ap.claims_vulnerable(clean)) == []
    assert failed(ap.claims_job(seen(JOB), 10)) == []
    assert failed(ap.claims_attack(seen(*ATTACK, probability=0.9), clean)) == []
    assert failed(ap.claims_fixed(seen(status="fixed", variants=["stale_code"]))) == []
    done = seen(*ATTACK, status="fixed", until="2026-12-23", variants=["was_exposed"])
    assert failed(ap.claims_restarted(done)) == []


def test_nothing_found_proves_nothing():
    nothing = seen()
    assert len(failed(ap.claims_job(nothing, 10))) == 3
    assert "none is weighed below high" in failed(ap.claims_attack(nothing, nothing))


@pytest.mark.parametrize("ratio", [4, 20])
def test_a_job_weighed_otherwise_than_the_pack_says_fails(ratio):
    assert failed(ap.claims_job(seen(JOB | {"likelihood_ratio": ratio}), 10))


@pytest.mark.parametrize("missing", range(len(ATTACK)))
def test_each_sign_of_the_attack_is_needed(missing):
    left = [f for i, f in enumerate(ATTACK) if i != missing]
    assert failed(ap.claims_attack(seen(*left, probability=0.9), seen()))


def test_a_sign_on_a_clean_server_fails_and_an_exposure_or_a_suppressed_one_doesnt():
    assert failed(ap.claims_vulnerable(seen(ATTACK[0], variants=["vulnerable"])))
    other = finding("files.web", "medium", "path:/x/.env", category=EXPOSURE)
    explained = ATTACK[1] | {"suppressed_by": "rule"}
    assert not failed(ap.claims_vulnerable(seen(other, explained, variants=["vulnerable"])))


def test_the_known_limit_going_away_is_noticed():
    more = finding("web.new_script_hit", "high", f"path:{ap.HIDDEN}")
    assert failed(ap.claims_attack(seen(*ATTACK, more, probability=0.9), seen()))


@pytest.mark.parametrize("name", ap.SCENARIOS)
def test_the_server_scripts_are_filled_in_and_parse(name):
    s = ap.SCENARIOS[name]
    for script in (s.install + ap.SITE, ap.JOB, ap.JOB_DONE + ap.ATTACK, s.fix):
        filled = ap.fill(script, s)
        assert "@" not in filled
        subprocess.run(["/bin/bash", "-n"], input=filled, text=True, check=True)
