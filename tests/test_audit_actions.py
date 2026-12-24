"""`.github/scripts/audit-actions.sh`, with a stand-in for `gh`: nothing is sent to GitHub."""

import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parent.parent / ".github" / "scripts" / "audit-actions.sh"
HASH = "0123456789abcdef0123456789abcdef01234567"


@pytest.fixture
def audit(tmp_path):
    def run(gh: str, *uses: str) -> subprocess.CompletedProcess[str]:
        workflows = tmp_path / "workflows"
        workflows.mkdir()
        (workflows / "ci.yml").write_text("".join(f"      - uses: {u}\n" for u in uses))
        stand_in = tmp_path / "gh"
        stand_in.write_text(f'#!/usr/bin/env bash\necho "$*" >> "$CALLS"\n{gh}\n')
        stand_in.chmod(0o700)
        env = {
            **os.environ,
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "CALLS": str(tmp_path / "calls"),
            "AUDIT_RETRY_SECONDS": "0",
        }
        return subprocess.run(
            [str(SCRIPT), str(workflows)], env=env, capture_output=True, text=True, timeout=30
        )

    return run


def test_no_advisories_passes(audit, tmp_path):
    done = audit("exit 0", f"actions/checkout@{HASH}  # v7.0.1")
    assert (done.returncode, done.stdout) == (
        0,
        "No security advisories for the pinned GitHub Actions.\n",
    )
    assert "affects=actions/checkout@7.0.1" in (tmp_path / "calls").read_text()


def test_an_advisory_is_reported_once_under_the_actions_repository(audit):
    done = audit(
        'echo "GHSA-aaaa-bbbb-cccc (high) https://example.com/a"',
        f"owner/scan/init@{HASH}  # v2.1",
        f"owner/scan/upload@{HASH} # 2.1",
    )
    assert (done.returncode, done.stdout) == (
        1,
        "Found 1 security advisory affecting the pinned GitHub Actions:\n"
        "owner/scan 2.1: GHSA-aaaa-bbbb-cccc (high) https://example.com/a\n",
    )


def test_a_failed_try_is_retried_and_its_reply_is_not_an_advisory(audit):
    failing_once = '[ "$(wc -l < "$CALLS")" -gt 1 ] || { echo "a problem"; exit 1; }'
    done = audit(failing_once, f"actions/checkout@{HASH}  # v7.0.1")
    assert done.returncode == 0, done.stdout


def test_no_answer_is_not_a_pass(audit):
    done = audit("exit 1", f"actions/checkout@{HASH}  # v7.0.1")
    assert done.returncode == 2
    assert "didn't answer for actions/checkout" in done.stdout


@pytest.mark.parametrize("unknown", ["actions/cache@v6", f"actions/cache@{HASH}"])
def test_an_action_whose_version_is_unknown_is_not_a_pass(audit, unknown):
    done = audit("exit 0", f"actions/checkout@{HASH}  # v7.0.1", unknown)
    assert done.returncode == 2
    assert unknown in done.stdout


def test_a_folder_with_no_actions_is_not_a_pass(audit):
    assert audit("exit 0").returncode == 2
