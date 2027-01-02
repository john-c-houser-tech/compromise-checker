"""Units in memory for signed-in accounts, folders systemd was told to load services from
(persistence.unit_folders), and start-up programs no package owns (persistence.start_programs)."""

import pytest
from test_checks import of, run, snap
from test_snapshot import host_records, rec, snapshot_of_records

from checker.checks import Context, run_checks
from checker.checks.start_programs import BUILDERS
from checker.fleet import _not_hiding
from checker.snapshot import compare

EFI = "/boot/efi/EFI/ubuntu/"


def unit(path, **more):
    facts = {"type": "-", "sha256": "a" * 64, "mode": "0644", "uid": 1000, "runtime_uid": 1000}
    return {f"/run/user/1000/systemd/{path}": facts | more}


def new_units(items, before=None):
    target = {
        "/run/user/1000/systemd/generator.late/a.service": {
            "type": "-",
            "sha256": "a" * 64,
            "made_from": "autostart",
        }
    }  # what one link leads to
    before = snap(systemd=target | (before or {}))
    after = snap(systemd=target | items)
    found = run([], after, baseline=before, baseline_snapshot=before)
    return of(found, "persistence.changes") + of(found, "persistence.homes")


def test_a_service_in_memory_for_a_signed_in_account():
    for place in ("user/hid.service", "transient/ev.service", "generator.late/x.service"):
        changed, named = new_units(unit(place))
        path = f"/run/user/1000/systemd/{place}"
        assert (changed.band, changed.variant, changed.entities) == (
            "medium",
            "systemd",
            [f"path:{path}"],
        )
        assert (named.band, named.variant, named.summary) == ("info", "unit", path)
    [named] = new_units(unit("user/hid.service"), unit("user/hid.service"))  # there then too
    assert named.check == "persistence.homes"
    assert new_units({}, unit("user/hid.service")) == []  # the account isn't signed in now
    changed = new_units(unit("user/hid.service", sha256="b" * 64), unit("user/hid.service"))
    assert [f.band for f in changed] == ["medium", "info"]


@pytest.mark.parametrize(
    "item",
    [
        unit("transient/app-foot-1.scope"),
        unit("transient/app-foot-1.scope.d/50-Slice.conf"),
        unit("user/a.scope.d/order.conf", made_from="nothing"),
        unit("generator.late/app-snap@autostart.service", made_from="autostart"),
        unit("generator.late/x.target.wants/a.service", type="l",
             resolved="/run/user/1000/systemd/generator.late/a.service"),
    ],
)  # fmt: skip
def test_what_systemd_makes_itself_is_nothing_new(item):
    assert new_units(item) == []
    [(path, facts)] = item.items()
    changed = {path: facts | {"sha256": "b" * 64}}
    assert new_units(changed, item) == []


def test_a_link_out_of_that_memory_and_a_unit_elsewhere_are_judged():
    link = unit("user/a.service", type="l", resolved="/home/amy/.x/a.service")
    other = unit("user/a.service", type="l", resolved="/run/user/1001/systemd/user/a.service")
    for item in (link, other):
        assert [f.check for f in new_units(item)] == ["persistence.changes", "persistence.homes"]
    facts = next(iter(unit("x").values())) | {"made_from": "nothing"}
    found = new_units({"/etc/systemd/system/x.service": facts})
    assert [f.band for f in found] == ["medium"]  # only what is in memory can be systemd's own


@pytest.mark.parametrize("where", ["/run/systemd/", "/run/user/1000/systemd/"])
def test_settings_for_a_service_made_at_run_time_are_judged(where):
    facts = {"type": "-", "sha256": "a" * 64}
    for name, judged in (
        ("ssh.service.d/x.conf", True),
        ("x.timer.d/x.conf", True),
        ("session-1.scope.d/50-Slice.conf", False),
        ("app.slice", False),
    ):
        found = new_units({f"{where}transient/{name}": facts})
        assert bool(of(found, "persistence.changes")) is judged, name


def test_a_link_is_passed_only_where_its_target_is_judged_itself():
    own = "/run/user/1000/systemd/"
    facts = {"type": "-", "sha256": "a" * 64}
    link = {"type": "l"}
    for items in (
        {"user/evil.service": link | {"resolved": own + "hidden/evil.service"}},
        {"user/evil.service": link | {"resolved": own + "user/not-recorded.service"}},
        {"user/evil.service": link | {"resolved": own + "user/folder.d"},
         "user/folder.d": {"type": "d"}},
        {"user/evil.service": link | {"resolved": "/run/user/7/systemd/user/a.service"},
         "../../7/systemd/user/a.service": facts},
        {  # settings that are a login's in their own place, and a service's through the link
            "user/gpg.service.d": link | {"resolved": own + "transient/x.scope.d"},
            "transient/x.scope.d/y.conf": facts,
        },
        {"user/gpg.service": link | {"resolved": own + "transient/x.scope"},
         "transient/x.scope": facts},
        {"transient/x.scope.d/evil.service": facts},
        {"transient/x.scope.d/more/y.conf": facts},
    ):  # fmt: skip
        found = new_units(
            {(own + name).replace("1000/systemd/../../", ""): i for name, i in items.items()}
        )
        found = [f for f in found if "/7/" not in f.entities[0]]
        assert of(found, "persistence.changes"), items


def test_a_service_of_d_bus_is_passed_only_as_a_package_s():
    source = "/usr/share/dbus-1/services/org.x.Y.service"
    item = unit("transient/dbus-:1.3-org.x.Y@0.service", made_from="dbus", made_from_file=source)
    for services, passed in (
        ({"unowned": [], "complete": True}, True),
        ({"unowned": [source], "complete": True}, False),
        ({"unowned": [], "complete": False}, False),
        (None, False),
    ):
        before, after = snap(systemd={}), snap(systemd=item)
        if services:
            after.live["dbus_services"] = services
        found = run([], after, baseline=before, baseline_snapshot=before)
        assert bool(of(found, "persistence.changes")) is not passed


def test_a_unit_in_a_folder_only_this_check_knew_of_may_have_been_there():
    path = "/srv/u/x.service"
    item = {path: {"type": "-", "sha256": "a" * 64, "unit_folder": "/srv/u",
                   "ctime": "2026-01-01T00:00:00+00:00"}}  # fmt: skip
    told = {"/srv/u": {"told": [["server", "SYSTEMD_UNIT_PATH"]]}}
    for then, doubt in ((snap(systemd={}, unit_folders=told), False), (snap(systemd={}), True)):
        after = snap(systemd=item, unit_folders=told)
        after.live["systemd_scope"] = {"system": ["/etc/systemd"]}
        found = of(run([], after, baseline=then, baseline_snapshot=then), "persistence.changes")
        assert all(f.uncertain for f in found) if doubt else not found[0].uncertain


def folders(now, before=None, older=False):
    after = snap(unit_folders=now)
    baseline = None if before is None else snap() if older else snap(unit_folders=before)
    found = run([], after, baseline=baseline, baseline_snapshot=baseline)
    return [(f.band, f.summary) for f in of(found, "persistence.unit_folders")]


def told(*pairs):
    return {"told": [list(pair) for pair in pairs]}


def test_systemd_told_to_load_services_from_another_folder():
    system = {"/var/tmp/.u": told(("server", "SYSTEMD_UNIT_PATH"))}
    said = (
        "systemd also looks for services in /var/tmp/.u, for the server,"
        " as SYSTEMD_UNIT_PATH says: "
    )
    assert folders(system, {}) == [("high", said + "new since the baseline")]
    assert folders(system) == [("medium", said + "there is no baseline to compare with")]
    assert folders(system, {}, older=True) == [
        ("medium", said + "the baseline's check didn't look for this")
    ]
    assert folders(system, system) == []
    for who, whose in ((1000, "the account with UID 1000"), ("every account", "every account")):
        [(band, text)] = folders({"/srv/x": told((who, "SYSTEMD_GENERATOR_PATH"))}, {})
        assert band == "high" and f"services in /srv/x, for {whose}, as SYSTEMD_GEN" in text
    [(_, text)] = folders({"[unprintable]": told(("server", "SYSTEMD_UNIT_PATH"))}, {})
    assert "in a folder whose name systemd can't show, for" in text


def test_one_account_s_folder_doesn_t_stand_for_another_s():
    desktop = {"/srv/x": told((1000, "XDG_CONFIG_HOME"))}
    assert folders(desktop, {}) == []
    both = {"/srv/x": told((1000, "XDG_CONFIG_HOME"), ("server", "SYSTEMD_UNIT_PATH"))}
    [(band, text)] = folders(both, desktop)  # an account's folder, now the server's as well
    assert band == "high" and "for the server, as SYSTEMD_UNIT_PATH says" in text
    assert folders(desktop, both) == []


def program(data, packaged=False, **more):
    return {"sha256": data * 64, "size": 9, "settings": False, "packaged": packaged} | more


GRUB = {"sha256": "e" * 64, "size": 9, "settings": True}
UBUNTU = {
    EFI + "shimx64.efi": program("a", True),
    EFI + "grubx64.efi": program("b", True),
    EFI + "grub.cfg": GRUB,
}


def programs(now, before, looked=("/boot/efi",), then=("/boot/efi",), compared=True,
             packages=({}, {}), mounted=((), ()), mounts=None):  # fmt: skip
    after, baseline = (
        snap(packages=listed, **({} if items is None else {"start_programs": items}))
        for items, listed in ((now, packages[1]), (before, packages[0]))
    )
    after.live["start_programs"] = {
        "looked": list(looked),
        "compared": compared,
        "mounted": list(mounted[0]),
    }
    if mounts:
        after.sections["mounts"] = snap(mounts=mounts).sections["mounts"]
    baseline.live["start_programs"] = {
        "looked": list(then),
        "compared": True,
        "mounted": list(mounted[1]),
    }
    context = Context(
        host="h", bundle_id="b2", events=[], snapshot=after, baseline_id="b0",
        since_baseline=compare(baseline, after), since_previous=None,
        earlier_events=lambda: [], baseline_events=lambda: [], baseline_snapshot=baseline,
        previous_snapshot=None,
    )  # fmt: skip
    found, _ = run_checks(context)
    return (
        of(found, "persistence.start_programs"),
        [gap for gap in context.gaps if "start-up" in gap],
    )


def test_a_start_up_program_no_package_has():
    evil = program("d")
    for name, how in (("grubx64.efi", "changed"), ("x.efi", "new")):
        [found], gaps = programs(UBUNTU | {EFI + name: evil}, UBUNTU)
        assert (found.band, found.variant, found.entities) == (
            "high",
            "program",
            [f"path:{EFI}{name}"],
        )
        assert f"{how} since the baseline" in found.summary and found.uncertain is None
        assert gaps == []
    [found], _ = programs(UBUNTU | {EFI + "x.efi": evil}, UBUNTU, compared=False)
    assert "couldn't be read whole" in found.uncertain


def test_what_ordinary_servers_start_from_says_nothing():
    assert programs(UBUNTU, UBUNTU) == ([], [])
    updated = UBUNTU | {EFI + "grubx64.efi": program("c", True)}  # its package's new one
    assert programs(updated, UBUNTU) == ([], [])
    again = UBUNTU | {"/boot/efi/EFI/BOOT/BOOTX64.EFI": program("b")}  # a copy of one it had
    assert programs(again, UBUNTU) == ([], [])
    assert programs({}, UBUNTU) == ([], [])


def test_grubs_settings_on_the_start_up_disk():
    [found], _ = programs(UBUNTU | {EFI + "grub.cfg": GRUB | {"sha256": "f" * 64}}, UBUNTU)
    assert (found.band, found.variant) == ("medium", "settings")


def test_a_server_that_builds_its_own_start_up_programs():
    uki = "/efi/EFI/Linux/arch.efi"
    before, after = {uki: program("a")}, {uki: program("b")}
    where = {"looked": ("/efi",), "then": ("/efi",)}
    [found], _ = programs(after, before, **where)
    assert (found.band, found.variant) == ("medium", "own")
    old, new = {"linux": {"version": "1"}}, {"linux": {"version": "2"}}
    [found], _ = programs(after, before, packages=(old, new), **where)
    assert (found.band, found.variant) == ("low", "updated") and "(linux): " in found.summary
    grub = {"/efi/EFI/arch/grub.cfg": GRUB}  # no update of a package's makes that one again
    both, _ = programs(after | grub, before, packages=(old, new), **where)
    assert sorted((f.band, f.variant) for f in both) == [
        ("low", "updated"),
        ("medium", "settings"),
    ]
    other = ({"nginx": {"version": "1"}}, {"nginx": {"version": "2"}})
    assert programs(after, before, packages=other, **where)[0][0].band == "medium"
    # An update explains nothing where every program was a package's.
    [found], _ = programs(UBUNTU | {EFI + "x.efi": program("d")}, UBUNTU, packages=(old, new))
    assert found.band == "high"


def test_each_start_up_disk_is_judged_for_itself():
    """On Rocky: /boot's rescue kernel has outlived its package, and the boot loaders haven't."""
    looked = {"looked": ("/boot/efi", "/boot"), "then": ("/boot/efi", "/boot")}
    before = UBUNTU | {
        "/boot/vmlinuz-0-rescue-" + "a" * 32: program("a"),
        "/boot/vmlinuz-1": program("b", True),
    }
    evil = before | {EFI + "grubx64.efi": program("d"), "/boot/vmlinuz-1": program("7")}
    found, gaps = programs(evil, before, **looked)
    assert [(f.variant, f.band) for f in found] == [("program", "high"), ("program", "high")]
    assert gaps == []
    # A rescue kernel outlives the package of the kernel it was copied from.
    for made in ("/boot/vmlinuz-0-rescue-" + "a" * 32, "/boot/vmlinuz-0-rescue-" + "b" * 32):
        [finding], _ = programs(before | {made: program("9")}, before, **looked)
        assert (finding.variant, finding.band) == ("own", "medium")
        assert "A rescue kernel stays when" in finding.summary
    # Put there, with no package's copy: not because of the rescue kernel.
    [finding], _ = programs(before | {"/boot/vmlinuz-9": program("9")}, before, **looked)
    assert finding.band == "high"
    # A baseline that looked at the one but not the other.
    found, [gap] = programs(evil, UBUNTU, looked=("/boot/efi", "/boot"), then=("/boot/efi",))
    assert [f.entities for f in found] == [[f"path:{EFI}grubx64.efi"]]
    assert gap.endswith("/boot, where the baseline's check saw none")


def test_which_packages_start_up_programs_are_built_with():
    for name in ("linux", "linux-lts", "linux-image-6.8.0-1-generic:amd64", "grub-efi-amd64",
                 "systemd", "amd-ucode", "kernel-core.x86_64", "limine", "mkinitcpio"):  # fmt: skip
        assert BUILDERS.match(name), name
    for name in ("linuxconsole", "grubby2x", "nginx", "python-systemd", "limineage"):
        assert not BUILDERS.match(name), name


def test_a_start_up_disk_only_one_of_the_two_checks_saw():
    found, [gap] = programs(UBUNTU | {EFI + "x.efi": program("d")}, {}, then=())
    assert found == [] and "/boot/efi, where the baseline's check saw none" in gap
    assert _not_hiding(gap)
    found, [gap] = programs(UBUNTU, None, then=())  # a baseline from before 0.3.14
    assert found == [] and _not_hiding(gap)
    found, [gap] = programs({}, UBUNTU, looked=())
    assert found == [] and gap.startswith("start-up programs not seen this time: /boot/efi")
    assert not _not_hiding(gap)


def test_what_of_the_start_up_disk_was_not_seen_is_said():
    lost = {EFI + "grubx64.efi": {"sha256": None, "size": 9, "settings": False}}
    [found], _ = programs(UBUNTU | lost, UBUNTU)
    assert found.band == "high" and "couldn't be read" in found.uncertain
    assert "not the same as" not in found.summary
    found, [gap] = programs(UBUNTU | lost, UBUNTU | lost)
    assert found == [] and gap == "a start-up program couldn't be read: " + EFI + "grubx64.efi"
    # The disk was there at the baseline, and is only a folder now.
    found, [gap] = programs(UBUNTU, UBUNTU, mounted=((), ("/boot/efi",)))
    assert found == [] and gap.startswith("no start-up disk is mounted there now")
    assert not _not_hiding(gap)
    assert programs(UBUNTU, UBUNTU, mounted=(("/boot/efi",), ("/boot/efi",))) == ([], [])


def test_a_start_up_disk_connected_only_when_it_is_used():
    idle = {"/efi": {"point": "/efi", "fstype": "autofs", "auto": True}}
    before = {"/efi/EFI/a.efi": program("a")}
    assert programs({}, before, looked=(), then=("/efi",), mounts=idle) == ([], [])


def test_from_the_collectors_records(tmp_path):
    def taken(*extra):
        return snapshot_of_records(host_records(extra=extra), tmp_path)

    older = taken()
    assert not {"unit_folders", "start_programs"} & set(older.sections)
    whole = {"looked": ["/efi"], "mounted": ["/efi"], "compared": True}
    sent = taken(
        rec("systemd", "unit_folder", path="/srv/u", variable="SYSTEMD_UNIT_PATH", uid=None,
            system=True),
        rec("systemd", "unit_folder", path="/srv/u", variable="XDG_CONFIG_HOME", uid=5,
            system=False),
        rec("systemd", "unit_folders_summary", named=1, complete=True),
        rec("system_files", "start_program", path="/efi/EFI/x", size=3, sha256="a" * 64,
            settings=False, packaged=False, mtime="2027-01-01T00:00:00Z"),
        rec("system_files", "start_programs_summary", **whole),
        rec("system_files", "start_programs_done", complete=True),
    )  # fmt: skip
    assert sent.sections["unit_folders"].items == {
        "/srv/u": told(("server", "SYSTEMD_UNIT_PATH"), (5, "XDG_CONFIG_HOME"))
    }
    assert sent.sections["start_programs"].items == {
        "/efi/EFI/x": {"size": 3, "sha256": "a" * 64, "settings": False, "packaged": False}
    }
    assert sent.sections["unit_folders"].complete and sent.sections["start_programs"].complete
    cut = taken(
        rec("systemd", "unit_folders_summary", named=30, complete=False),
        rec("system_files", "start_programs_summary", **whole),  # and stopped there
    )
    assert not cut.sections["unit_folders"].complete
    assert not cut.sections["start_programs"].complete
    # Stopped while it looked through a folder: what was found is still told.
    stopped = taken(
        rec("systemd", "systemd_scope", system=["/run/user"], files=[], dirs=[]),
        rec("systemd", "unit_folder", path="/srv/u", variable="SYSTEMD_UNIT_PATH", uid=None,
            system=True),
    )  # fmt: skip
    assert stopped.sections["unit_folders"].items
    unclear = taken(rec("systemd", "unit_folders_summary", named=0, complete=True, unclear=["/x"]))
    assert not unclear.sections["unit_folders"].complete
    for running in (True, False):  # a container without systemd has nobody to ask
        unasked = taken(
            rec("systemd", "unit_folders_summary", named=0, complete=True, running=running,
                command={"problem": "exit status 1"}),
        )  # fmt: skip
        assert unasked.sections["unit_folders"].complete is not running
    assert cut.sections["systemd"].complete and cut.sections["privileged_files"].complete


@pytest.mark.parametrize(
    ("path", "band"),
    [
        ("/boot/efi/EFI/almalinux/grubx64.efi", "high"),
        ("/boot/efi/EFI/BOOT/BOOTX64.EFI", "high"),
        ("/efi/EFI/Linux/a.efi", "high"),
        ("/boot/vmlinuz-6.8.0-1-generic", "high"),
        ("/boot/config-6.8.0-1-generic", "low"),
        ("/boot/vmlinuz-notes/readme", "low"),
        ("/opt/boot/vmlinuz-1", "low"),
        ("/usr/lib/shim/shimx64.efi.signed", "high"),
        ("/usr/lib/modules/6.1/vmlinuz", "high"),
        ("/usr/lib/modules/6.1/x.ko", "medium"),
    ],
)
def test_a_boot_loader_or_kernel_that_differs_from_its_package(path, band):
    for result in ("changed", "missing"):
        item = {"result": result, "results": [result], "package": "p"}
        [found] = of(run([], snap(package_changes={path: item})), "package.changed")
        assert found.band == band, (path, result)


def test_a_kernel_that_package_changed_reports_isn_t_reported_twice():
    path = "/boot/vmlinuz-1"
    before = {path: program("b", True)}
    live = {"start_programs": {"looked": ["/boot"], "mounted": [], "compared": True}}
    old = snap(start_programs=before)
    now = snap(
        start_programs={path: program("c")},
        package_changes={path: {"results": ["changed"], "package": "kernel-core"}},
    )
    for each in (old, now):
        each.live.update(live)
    findings = run([], now, baseline=old, baseline_snapshot=old)
    assert [f.check for f in findings if f.band == "high"] == ["package.changed"]


def test_a_start_up_disk_that_isn_t_mounted_is_the_coverage_s_to_say():
    def found(then, now):
        gaps: list[str] = []
        files = {EFI + name: {"results": ["missing"], "package": "p"} for name in "ab"}
        old, new = snap(mounts=then), snap(mounts=now, package_changes=files)
        context = Context("web01", "b2", [], new, baseline_id="b0", baseline_snapshot=old,
                          since_baseline=compare(old, new), gaps=gaps)  # fmt: skip
        findings, _ = run_checks(context)
        return len(of(findings, "package.changed")), [g for g in gaps if "mounted" in g]

    disk = {"x": {"point": "/boot/efi", "fstype": "vfat"}}
    assert found(disk, {}) == (
        0, ["start-up files not compared, as their disk isn't mounted: /boot/efi"]
    )  # fmt: skip
    assert found(disk, disk) == (2, [])


def test_a_program_that_couldn_t_be_compared_is_said():
    gaps: list[str] = []
    items = {
        "/usr/bin/ls": {"results": ["refused"], "package": "coreutils"},
        "/usr/share/x/test.key": {"results": ["refused"], "package": "x"},
    }
    run_checks(Context("web01", "b2", [], snap(package_changes=items, mounts={}), gaps=gaps))
    assert "1 program(s) couldn't be compared with their package: /usr/bin/ls" in gaps
    # An older collector left some out on purpose, so a check it made doesn't say so.
    gaps.clear()
    run_checks(Context("web01", "b2", [], snap(package_changes=items), gaps=gaps))
    assert [g for g in gaps if "compared with their package" in g] == []


def test_grub_s_settings_written_again_in_other_words():
    path = EFI + "rocky/grub.cfg"

    def found(then, now):
        before, after = ({path: {"settings": True, "size": 1, **item}} for item in (then, now))
        return [f.variant for f in programs(UBUNTU | after, UBUNTU | before)[0]]

    same, other = {"starts": "702a-90 /grub2/grub.cfg"}, {"starts": "702a-91 /grub2/grub.cfg"}
    assert found({"sha256": "1", **same}, {"sha256": "2", **same}) == []
    assert found({"sha256": "1", **same}, {"sha256": "2", **other}) == ["settings"]
    assert found({"sha256": "1", **same}, {"sha256": "2"}) == ["settings"]
    assert found({"sha256": "1"}, {"sha256": "2"}) == ["settings"]


def test_a_boot_loader_others_can_read_hides_nothing():
    """A disk mounted with other rights than the package says; that they can write one is high."""
    from checker.checks.integrity import _mode_change

    path = "/boot/efi/EFI/rocky/shimx64.efi"
    for mode, band in (("100755", "medium"), ("100777", "high"), ("120777", "high")):
        item = {"expected_mode": "100700", "mode": mode}
        assert _mode_change(path, item, True, False, False)[1] == band
    assert (
        _mode_change(path, {"expected_mode": "100700", "mode": "100755"}, True, False, True)[1]
        == "high"
    )
