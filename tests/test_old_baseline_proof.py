"""The old-baseline proof's judging, and reading the lists its images are checked by. No servers."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "integration"))
import local_vm  # noqa: E402
import old_baseline_proof as proof  # noqa: E402


def _finding(title="A new file", band="medium", entities=(), check="persistence.files"):
    return {"check": check, "title": title, "band": band, "entities": list(entities)}


def test_only_what_the_older_release_did_not_say_fails():
    old = [_finding(entities=["path:/etc/a", "pid:10"]), _finding("A reboot", "low", ["boot:1"])]
    same = [_finding(entities=["pid:99", "path:/etc/a"]), _finding("A reboot", "low", ["boot:2"])]
    assert proof.only_new(same, old) == []
    assert proof.only_new([], old) == [], "saying less isn't what this proof is about"
    for more in (
        _finding("An sshd setting was added", entities=["path:/run/tmpfiles.d/static-nodes.conf"]),
        _finding(entities=["path:/etc/b"]),
        _finding(band="high", entities=["path:/etc/a"]),
        _finding(check="sshd.config", entities=["path:/etc/a"]),
    ):
        assert proof.only_new([*same, more], old) == [more]
    assert proof.only_new([_finding(band="low", entities=["path:/etc/a"])], old) == []


def test_the_fleet_page_s_words_are_the_ones_looked_for():
    source = (proof.ROOT / "checker" / "fleet.py").read_text()
    assert f'f"{proof.LESS}: ' in source


def test_an_image_s_hash_is_read_from_each_maker_s_list():
    one, two = "a" * 64, "b" * 64
    ubuntu = f"{two} *ubuntu-24.04-minimal.img\n{one} *ubuntu-24.04.img\n"
    assert local_vm.listed_hash(ubuntu, "ubuntu-24.04.img") == one
    rocky = f"# Rocky-9.qcow2: 649199616 bytes\nSHA256 (Rocky-9.qcow2) = {one}\n"
    assert local_vm.listed_hash(rocky, "Rocky-9.qcow2") == one
    assert local_vm.listed_hash(f"{one}  Arch.qcow2", "Arch.qcow2") == one
    # A name that only holds it, or only starts like it, is another file.
    assert local_vm.listed_hash(f"{two}  Alma-ext4-latest.qcow2", "latest.qcow2") is None
    assert local_vm.listed_hash("", "Arch.qcow2") is None
