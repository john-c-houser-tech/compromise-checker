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


class Updating:
    """A server whose update service answers `systemctl show` with these, one after another."""

    def __init__(self, *answers: tuple[str, str, str, str], before: str = "", start: int = 0):
        self.answers, self.before, self.start = list(answers), before, start
        self.asked = []

    def out(self, command: str) -> str:
        return self.run(command).stdout.strip()

    def run(self, command: str, **_: object) -> subprocess.CompletedProcess:
        self.asked.append(command)
        code, text = 0, ""
        if "-P InvocationID" in command:
            text = self.before
        elif " start " in command:
            code = self.start
        else:
            answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
            if answer:
                names = ("InvocationID", "ActiveState", "Result", "ExecMainStatus")
                text = "".join(f"{n}={v}\n" for n, v in zip(names, answer, strict=True))
        return subprocess.CompletedProcess(command, code, text, "no such unit" if code else "")


def test_the_updates_are_asked_about_until_they_end():
    going, done = ("b", "activating", "success", "0"), ("b", "inactive", "success", "0")
    # The answer lost midway is D-Bus being replaced; "a" is an earlier run, which ended well.
    node = Updating(("a", "inactive", "success", "0"), going, (), going, done, before="a")
    assert install_proof.run_updates(node, 60, 0) == install_proof.UPDATES_WENT_WELL
    assert "--no-block" in node.asked[1]  # nothing for the update to cut off


def test_updates_that_fail_never_start_or_never_end_are_told():
    failed = Updating(("b", "failed", "exit-code", "1"))
    assert install_proof.run_updates(failed, 60, 0) == "failed exit-code 1"
    assert "no such unit" in install_proof.run_updates(Updating((), start=5), 60, 0)
    stuck = install_proof.run_updates(Updating(("b", "activating", "success", "0")), 0.05, 0)
    assert stuck.startswith("still going") and "activating" in stuck
    earlier = Updating(("a", "inactive", "success", "0"), before="a")
    assert install_proof.run_updates(earlier, 0.05, 0).startswith("still going")
