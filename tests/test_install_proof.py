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
    """A server whose update service answers `systemctl show` with these, one after another, the
    first before the start; None: no answer in time."""

    def __init__(self, *answers: tuple[str, ...] | None, start: int | None = 0):
        self.answers, self.start, self.asked = list(answers), start, []

    def run(self, command: str, **_: object) -> subprocess.CompletedProcess:
        self.asked.append(command)
        if " start " in command:
            if self.start is None:
                raise subprocess.TimeoutExpired(command, 60)
            return subprocess.CompletedProcess(command, self.start, "", "no such unit")
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if answer is None:
            raise subprocess.TimeoutExpired(command, 60)
        names = ("InvocationID", "ActiveState", "Result", "ExecMainStatus", "Job")
        text = "".join(f"{n}={v}\n" for n, v in zip(names, answer, strict=False))
        return subprocess.CompletedProcess(command, 0 if answer else 1, text, "")


NEVER = ("", "inactive", "success", "0")
EARLIER = ("a", "inactive", "success", "0")
GOING = ("b", "activating", "success", "0")
DONE = ("b", "inactive", "success", "0")


def test_the_updates_are_asked_about_until_they_end():
    # The answers lost midway are D-Bus being replaced.
    node = Updating(EARLIER, EARLIER, GOING, (), None, GOING, DONE)
    assert install_proof.run_updates(node, 60, 0) == install_proof.UPDATES_WENT_WELL
    assert "--no-block" in node.asked[1]  # nothing for the update to cut off
    assert len(node.answers) == 1


def test_a_run_the_timer_already_started_is_followed():
    node = Updating(GOING, GOING, DONE)
    assert install_proof.run_updates(node, 60, 0) == install_proof.UPDATES_WENT_WELL


def test_a_start_still_waiting_its_turn_is_waited_for():
    # The timer's run ended before systemd took the start: "b" is over, "c" is ours.
    node = Updating(GOING, (*DONE, "8905"), ("c", *GOING[1:], "8905"), ("c", *DONE[1:], ""))
    assert install_proof.run_updates(node, 60, 0) == install_proof.UPDATES_WENT_WELL
    assert len(node.answers) == 1


def test_updates_that_fail_never_start_or_never_end_are_told():
    failed = Updating(NEVER, ("b", "failed", "exit-code", "1"))
    assert install_proof.run_updates(failed, 60, 0) == "failed exit-code 1"
    assert "no such unit" in install_proof.run_updates(Updating(NEVER, start=5), 60, 0)
    assert "no answer" in install_proof.run_updates(Updating(NEVER, start=None), 60, 0)
    stuck = install_proof.run_updates(Updating(NEVER, GOING), 0.5, 0.01)
    assert stuck.startswith("still going") and "activating" in stuck


def test_an_earlier_run_never_passes_for_this_one():
    assert install_proof.run_updates(Updating(EARLIER), 0.5, 0.01).startswith("still going")


@pytest.mark.parametrize("before", [(), None])
def test_with_no_answer_before_the_start_it_is_not_guessed(before):
    assert "couldn't be read" in install_proof.run_updates(Updating(before, EARLIER), 60, 0)
