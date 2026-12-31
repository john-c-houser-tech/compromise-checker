"""What the collector reads of systemd's, against what the checks take as first read by 0.3.12
(plans/systemd-folders-2026-12-26.md). Here because the collector's own tests run on Python 3.9."""

import importlib.util
from pathlib import Path

from checker.checks.persistence import BOOT_VENDOR, NEW_UNIT_PLACES

SPEC = importlib.util.spec_from_file_location(
    "collector_for_places", Path(__file__).parents[1] / "checker/collector/collector.py"
)
collector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collector)


def test_only_what_0_3_11_didn_t_read_counts_as_first_read():
    """One of the places it read among NEW_UNIT_PLACES would hide a new file there."""
    five = ("/etc", "/run", "/usr/local/lib", "/usr/lib", "/lib")
    before = {
        *(f"{p}/systemd/{k}" for p in five
          for k in ("system", "user", "system-generators", "user-generators")),
        "/etc/systemd/system.control", "/run/systemd/system.control",
        *(f"/run/systemd/{k}" for k in ("transient", "generator", "generator.early",
                                        "generator.late")),
        "/etc/systemd/system.conf.d", "/etc/systemd/user.conf.d",
        "/etc/systemd/system.conf", "/etc/systemd/user.conf", "/var/lib/systemd/linger",
    }  # fmt: skip
    now = {*collector.SYSTEMD_FILES, *collector.SYSTEMD_DIRS, collector.LINGER_DIR}
    assert set(NEW_UNIT_PLACES["system"]) == now - before
    assert before <= now
    homes = {".config/systemd/user", ".config/systemd/user.control", ".local/share/systemd/user"}
    assert set(NEW_UNIT_PLACES["dirs"]) == set(collector.HOME_UNIT_DIRS) - homes
    assert homes <= set(collector.HOME_UNIT_DIRS)


def test_config_owners_are_sent_for_what_an_older_baseline_didn_t_read():
    """An update of systemd rewrites these: without their owners it can't be told as one."""
    files, prefixes = collector._config_owner_places({})
    for place in NEW_UNIT_PLACES["system"]:
        if place + "/" in BOOT_VENDOR:
            continue  # many packages' files: those none owns are named instead
        if place.startswith(("/etc/", "/usr/lib/", "/usr/share/")):
            assert place in files or (place + "/").startswith(tuple(prefixes)), place
    assert "/usr/lib/systemd/system/" not in prefixes  # a thousand files
