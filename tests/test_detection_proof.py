"""The detection proof's judging (the servers are only in the real run)."""

import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).parent / "integration"
sys.path.insert(0, str(HERE))  # it imports readonly_proof beside it
_spec = importlib.util.spec_from_file_location("detection_proof", HERE / "detection_proof.py")
detection = importlib.util.module_from_spec(_spec)
sys.modules["detection_proof"] = detection
_spec.loader.exec_module(detection)


def finding(check, band, summary, title="t"):
    return {"check": check, "band": band, "summary": summary, "title": title}


def test_each_behaviour_needs_its_finding_at_its_band():
    expected = detection.expectations("SHA256:backdoor")
    findings = [
        finding("account.uid0", "high", "cc-toor has UID 0"),
        finding("ssh.authorized_keys", "high", "root: ssh-ed25519 SHA256:backdoor in /root/.ssh"),
        finding("persistence.changes", "medium", "/etc/cron.d/cc-proof"),
        finding("persistence.changes", "low", "/etc/systemd/system/cc-proof.timer"),  # too low
        finding("ssh.login", "medium", "root from 203.0.113.1"),  # unexplained
    ]
    found, missing, other = detection.judge(findings, expected)
    assert len(found) == 3
    assert any(m.startswith("a systemd timer added") and "saw: low" in m for m in missing)
    assert len(missing) == len(expected) - 3
    assert other == ["medium ssh.login: t — root from 203.0.113.1"]


def test_the_attacks_use_the_runs_backdoor_key():
    assert "{root_key}" in detection.ATTACKS
    assert detection.ATTACKS.count("fail ") >= 8  # each step says when it couldn't be done


def test_a_title_can_be_required_too():
    [want] = [e for e in detection.expectations("k") if e.check == "process.executable"]
    summary = "cc-sleep (pid 9): /root/cc-sleep (deleted)"
    scratch = finding("process.executable", "high", summary, "A process running from a scratch dir")
    deleted = finding("process.executable", "high", summary, "A process whose program was deleted")
    assert detection.judge([scratch], [want])[1] and not detection.judge([deleted], [want])[1]


def test_a_suppressed_finding_is_not_a_detection():
    hidden = finding("account.uid0", "critical", "cc-toor has UID 0")
    hidden["suppressed_by"] = {"rule": "x"}
    found, missing, _ = detection.judge([hidden], detection.expectations("SHA256:x")[:1])
    assert found == [] and len(missing) == 1


def test_on_arch_no_mac_is_expected_and_the_key_is_pacman_s_keyring():
    # Arch has neither SELinux nor AppArmor out of the box; its signing keys are one keyring.
    ubuntu, arch = detection.expectations("k"), detection.expectations("k", "arch")
    assert [e.check for e in ubuntu if e.check == "mac.disabled"] == ["mac.disabled"]
    assert not [e for e in arch if e.check == "mac.disabled"]
    assert len(arch) == len(ubuntu) - 1
    [key] = [e for e in arch if e.title == "key"]
    found, missing, _ = detection.judge(
        [finding("software.repository", "medium", "/etc/pacman.d/gnupg/pubring.gpg", "A key")],
        [key],
    )
    assert found and not missing
    # A pacman repository added above core counts as the repository added.
    [repository] = [e for e in arch if e.title == "above others"]
    found, _, _ = detection.judge(
        [
            finding(
                "software.repository",
                "high",
                "cc-proof comes before core, extra: its packages are installed first",
                "A pacman repository was added above others",
            )
        ],
        [repository],
    )
    assert found
    # Added last (medium) is not what the attack did.
    found, missing, _ = detection.judge(
        [
            finding(
                "software.repository", "medium", "cc-proof, last", "A pacman repository was added"
            )
        ],
        [repository],
    )
    assert not found and missing


def test_arch_is_a_proof_image():
    import readonly_proof

    assert readonly_proof.IMAGES["arch"] == "linode/arch"


def test_omarchy_is_proved_as_arch_is():
    import readonly_proof

    assert readonly_proof.IMAGES["omarchy"] == "linode/arch"
    assert detection.expectations("k", "omarchy") == detection.expectations("k", "arch")


def test_the_planted_repository_goes_above_the_first_one(tmp_path):
    import re
    import subprocess

    [plant] = re.findall(r"^    first=\$\(.*?/etc/pacman.conf$", detection.ATTACKS, re.M | re.S)
    for first in ("core", "omarchy"):
        conf = tmp_path / f"{first}.conf"
        conf.write_text(f"[options]\nSigLevel = Required\n[{first}]\nServer = x\n[extra]\n")
        done = subprocess.run(
            ["bash", "-euc", plant.replace("/etc/pacman.conf", str(conf))],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
            env={"PATH": "/usr/bin:/bin", "repo": "[cc-proof]\\nServer = y\\n"},
        )
        assert done.returncode == 0, done.stderr
        lines = conf.read_text().splitlines()
        assert lines.index("[cc-proof]") < lines.index(f"[{first}]") < lines.index("[extra]")
