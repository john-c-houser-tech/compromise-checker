"""The install proof's own pieces that run here (tests/integration/install_proof.py)."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "integration"))
import install_proof  # noqa: E402
import readonly_proof  # noqa: E402


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or shutil.which("script") is None,
    reason="needs util-linux's script (macOS's takes other options)",
)
def test_answers_reach_a_prompt_that_needs_a_terminal():
    asks = (
        "python3 -I -c \"import sys; assert sys.stdin.isatty(), 'no terminal';"
        " print('first', input()); print('second', input())\""
    )
    done = subprocess.run(  # noqa: S603
        ["/bin/sh", "-c", install_proof.with_terminal(asks, "yes\nno\n")],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert "first yes" in done.stdout and "second no" in done.stdout


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or shutil.which("script") is None,
    reason="needs util-linux's script (macOS's takes other options)",
)
def test_the_command_s_exit_status_comes_back():
    done = subprocess.run(  # noqa: S603
        ["/bin/sh", "-c", install_proof.with_terminal("exit 3", "")],
        capture_output=True,
        timeout=60,
    )
    assert done.returncode == 3


def test_the_omarchy_computer_is_omarchy_s_setup_and_nothing_else():
    script = readonly_proof.omarchy_only_script()
    assert script.startswith(f"ARCH_MIRROR='{readonly_proof.OMARCHY_ARCH_MIRROR}'\n")
    assert "omarchy-apply-system" in script and "omarchy-provision-user" in script
    assert "{omarchy_keys}" not in script and "{omarchy_fingerprints}" not in script
    for left_out in ("{controller}", "{scanner_key}", "auditctl", "useradd -m scanner"):
        assert left_out not in script
    assert script.count("set -Eeu") == 1
