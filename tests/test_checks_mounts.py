"""Mounts over the system's folders and the kernel's lists (files.covered), and what they weaken."""

from types import SimpleNamespace

import pytest
from test_checks import of, run, snap
from test_snapshot import host_records, rec, snapshot_of_records

from checker.checks import COMPROMISE, Context, Finding
from checker.checks.mounts import MAX_NOTES, doubt_under_mounts, notes
from checker.collector import collector
from checker.scoring import score
from checker.snapshot import Snapshot


def mount(root="/", fstype="ext4", own=False, loop=False, mounts=1, auto=False):
    return {"root": root, "fstype": fstype, "own": own, "loop": loop, "mounts": mounts,
            "auto": auto}  # fmt: skip


def at(mounts):
    """The snapshot's section: each with its mount point."""
    return {key: {"point": key.partition(" #")[0], **item} for key, item in mounts.items()}


BIND = mount("/var/tmp/.x")
DISK = mount(own=True)


def covered(now, before=None, **summary):
    """files.covered's findings, with `before` as the baseline's mounts (None: no baseline)."""
    snapshot = snap(mounts=at(now))
    whole = {"mounts_complete": True, "system_mounts_complete": True}
    snapshot.live["process_summary"] = whole | summary
    baseline = None if before is None else before if isinstance(before, Snapshot) else (
        snap(mounts=at(before)))  # fmt: skip
    found = run([], snapshot, baseline=baseline, baseline_snapshot=baseline)
    return of(found, "files.covered")


def test_a_mount_over_a_system_folder():
    [first] = covered({"/usr/lib/x": BIND})
    assert (first.band, first.variant, first.entities) == ("medium", None, ["path:/usr/lib/x"])
    assert first.summary == (
        "something is mounted over /usr/lib/x, so the files that were there can't be seen: there"
        " is no baseline to compare with (mounted there: /var/tmp/.x of a file system of type ext4)"
    )
    [new] = covered({"/usr/lib/x": BIND}, {})
    assert new.band == "high" and "new since the baseline" in new.summary
    assert covered({"/usr/lib/x": BIND}, {"/usr/lib/x": BIND}) == []  # a note says it


@pytest.mark.parametrize(
    "now",
    [mount("/var/tmp/.y"), mount("/var/tmp/.x", "xfs"), mount("/var/tmp/.x", mounts=2)],
)
def test_another_mount_over_the_same_folder(now):
    [found] = covered({"/usr/lib/x": now}, {"/usr/lib/x": BIND})
    assert found.band == "high" and "changed since the baseline" in found.summary


def test_a_drive_connected_when_used_is_the_same_one_connected_or_not():
    idle = mount(fstype="autofs", mounts=0, auto=True)
    used = mount(fstype="nfs4", auto=True)
    assert covered({"/opt/tools": used}, {"/opt/tools": idle}) == []
    assert covered({"/opt/tools": idle}, {"/opt/tools": used}) == []
    assert len(covered({"/opt/tools": used | {"fstype": "ext4"}}, {"/opt/tools": used})) == 1
    plain = used | {"auto": False}
    assert len(covered({"/opt/tools": plain}, {"/opt/tools": idle})) == 1
    assert len(covered({"/opt/tools": idle}, {"/opt/tools": plain})) == 1


def test_a_baseline_from_before_mounts_were_looked_at():
    [found] = covered({"/usr/lib/x": BIND}, snap(host={}))
    assert found.band == "medium"
    assert "the baseline's check didn't look at mounts" in found.summary


@pytest.mark.parametrize(
    ("point", "item"),
    [
        ("/boot", DISK),
        ("/boot/efi", mount(fstype="vfat", own=True)),
        ("/efi", mount(fstype="autofs", mounts=0, auto=True)),
        ("/usr", DISK),
        ("/usr/local", DISK),
        ("/opt/data", DISK),
        ("/var", DISK),
        ("/var/lib/dpkg", mount(fstype="zfs", own=True)),
        ("/var/log", mount("/@log", "btrfs", own=True)),
        ("/var/log/audit", mount(fstype="xfs", own=True)),
        ("/etc/resolv.conf", mount("/var/lib/docker/containers/1/resolv.conf")),
        ("/etc/hosts", mount("/hosts", "tmpfs")),
        ("/proc", mount(fstype="proc")),
        ("/sys", mount(fstype="sysfs")),
        ("/sys/kernel/security", mount(fstype="securityfs")),
        ("/sys/fs/selinux", mount(fstype="selinuxfs")),
        ("/proc/sys", mount("/sys", "proc")),  # read-only, in a container
        ("/proc/stat", mount("/proc/stat", "fuse.lxcfs")),
        ("/proc/uptime", mount("/proc/uptime", "fuse.lxcfs")),
        ("/sys/devices/virtual/net", mount("/devices/virtual/net", "sysfs")),
        ("/run", mount(fstype="tmpfs")),
        ("/boot/firmware", mount(fstype="vfat", own=True)),
    ],
)
def test_what_ordinary_servers_and_containers_have(point, item):
    assert covered({point: item}) == covered({point: item}, {point: item}) == []
    assert covered({point: item}, snap(host={})) == []  # a baseline that didn't look
    found = covered({point: item}, {})
    kind = "automount" if item["fstype"] == "autofs" else "disk"
    low = item["own"] or kind == "automount"
    assert [(f.band, f.variant) for f in found] == ([("low", kind)] if low else [])


def test_a_disk_mounted_since_the_baseline_is_a_low_finding():
    [new] = covered({"/usr/local": DISK}, {})
    assert new.summary == (
        "a disk was mounted over /usr/local since the baseline, so the files that were there"
        " can't be seen (mounted there: / of a file system of type ext4)"
    )
    subvolume = mount("/@x", "btrfs", own=True)
    [new] = covered({"/usr": subvolume}, {})
    assert new.summary.startswith("a Btrfs subvolume was mounted over /usr since the baseline, so")
    [other] = covered({"/usr": subvolume | {"root": "/@y"}}, {"/usr": subvolume})
    assert other.band == "low" and other.summary.startswith(
        "what is mounted over /usr changed since the baseline, to another Btrfs subvolume, so"
    )


def test_a_start_up_disk_set_to_connect_when_it_is_used():
    idle = mount(fstype="autofs", mounts=0, auto=True)
    used = mount(fstype="vfat", own=True, auto=True)
    disk = mount(fstype="vfat", own=True)
    for now in (idle, used):
        for before in ({}, {"/boot": disk}):  # the same whether it is connected now or not
            [found] = covered({"/boot": now}, before)
            assert (found.band, found.variant, found.summary) == (
                "low",
                "automount",
                "the disk at /boot was set to connect only when it's used since the baseline, so"
                " the files that were there can't be seen",
            )
        for before in (idle, used):  # as it was at the baseline
            assert covered({"/boot": now}, {"/boot": before}) == []
    # It was connected when used at the baseline too, but to another disk.
    [found] = covered({"/boot": used | {"fstype": "ext4"}}, {"/boot": used})
    assert (found.band, found.variant) == ("low", "disk")
    other = used | {"root": "/x", "own": False}
    assert [f.band for f in covered({"/boot": other}, {"/boot": used})] == ["high"]


@pytest.mark.parametrize(
    ("point", "item"),
    [
        ("/usr/lib/x", DISK),
        ("/etc", DISK),
        ("/usr", BIND),
        ("/var/lib", BIND),
        ("/var/log", mount(fstype="tmpfs")),
        ("/var/log/journal", DISK),
        ("/var/lib/systemd/linger", DISK),
        ("/opt/app", BIND),
        ("/opt/app", mount(fstype="tmpfs")),
        ("/usr/local", mount(loop=True)),
        ("/usr/share/x", mount(fstype="nfs4")),
        ("/usr/share/x", mount(fstype="autofs")),
        ("/etc/hosts.allow", mount("/hosts", "tmpfs")),
        ("/run", mount(fstype="tmpfs", mounts=2)),
        ("/run", mount("/x", "tmpfs")),
        ("/run", DISK),
        ("/run/systemd/system", mount(fstype="tmpfs")),
        # Podman and systemd-nspawn have these: high only if they weren't there.
        ("/sys/fs/selinux", mount(fstype="tmpfs")),
        ("/sys", mount(fstype="tmpfs")),
    ],
)
def test_what_they_dont_have(point, item):
    assert [f.band for f in covered({point: item}, {})] == ["high"]


@pytest.mark.parametrize(
    ("point", "item"),
    [
        ("/proc/modules", mount("/var/tmp/m")),
        ("/proc/modules", mount("/proc/modules", "fuse.lxcfs")),  # not one of its files
        ("/proc/sys/kernel/tainted", mount("/uptime", "proc")),  # another file of the same kind
        ("/proc/sys", mount("/sys", "tmpfs")),
        ("/proc", mount(fstype="tmpfs")),
        ("/proc", mount("/1", "proc")),
        ("/proc", mount(fstype="proc") | {"other": True}),  # only processes, say
        ("/sys/class/net", mount("/class/net", "sysfs") | {"other": True}),
        ("/sys/module", mount(fstype="tmpfs")),
        ("/sys/module", mount("/module", "proc")),
        ("/sys/fs/selinux", mount("/var/tmp/x")),
        ("/sys", mount("/var/tmp/x")),
        ("/sys/devices/pci0000:00/virtio0/net/eth0/flags", mount("/var/tmp/x")),
    ],
)
def test_a_mount_over_the_kernels_own_lists_is_critical_whatever_the_baseline(point, item):
    for before in (None, {}, {point: item}):
        [found] = covered({point: item}, before)
        assert (found.band, found.variant) == ("critical", "kernel")
        assert f"something is mounted over {point}, so what the kernel says" in found.summary


def test_a_list_of_mounts_not_read_to_its_end():
    for part in ("mounts_complete", "system_mounts_complete"):
        [found] = covered({}, {}, **{part: False})
        assert (found.band, found.variant, found.uncertain) == ("high", "unread", None)
        assert "there are more mounts" in found.summary
    [found] = covered({}, {}, mounts_complete=False, system_mounts_complete=False)
    assert "the kernel's list of mounts couldn't be read to its end" in found.summary
    # An older collector's doesn't say: a gap, in the snapshot.
    old = snap()
    old.live["process_summary"] = {"mounts_complete": False}
    assert of(run([], old), "files.covered") == []


def test_loop_devices_are_named():
    [found] = covered({"/usr/local": mount(loop=True)})
    assert "a file made to look like a disk, / of a file system" in found.summary


# --- What a mount weakens ------------------------------------------------------------------


def privileged(*paths):
    return {p: {"type": "-", "mode": "4755", "uid": 0, "gid": 0, "setuid": True} for p in paths}


def doubts(now, before):
    """Which new set-user-ID files count for half, by what is mounted then and now."""
    files = privileged("/usr/lib/x/a", "/usr/lib/xy/b", "/usr/bin/c")
    snapshot = snap(mounts=at(now), privileged_files=files)
    baseline = snap(privileged_files={}) if before is None else (
        snap(mounts=at(before), privileged_files={}))  # fmt: skip
    found = of(run([], snapshot, baseline=baseline, baseline_snapshot=baseline), "files.privileged")
    assert len(found) == 3
    return {f.entities[0]: f.uncertain for f in found if f.uncertain}


def test_only_what_is_under_a_changed_mount_is_doubted():
    half = {"path:/usr/lib/x/a": "what is mounted over /usr/lib/x changed since the baseline"}
    assert doubts({"/usr/lib/x": BIND}, {}) == half
    assert doubts({"/usr/lib/x": BIND}, {"/usr/lib/x": mount("/var/tmp/.y")}) == half
    # Both checks saw the same files; no baseline, or one that says nothing of mounts.
    assert doubts({"/usr/lib/x": BIND}, {"/usr/lib/x": BIND}) == {}
    assert doubts({"/usr/lib/x": BIND}, None) == {}
    assert doubts({}, {}) == {}
    # Nor a disk as servers have, new or another: a low finding, it would weaken the report. Nor
    # a mount that is gone, which is no finding.
    for before in ({"/usr": DISK}, {}, {"/usr": mount(fstype="xfs", own=True)}, None):
        assert doubts({"/usr": DISK}, before) == {}
    assert doubts({}, {"/usr/lib/x": BIND}) == doubts({}, {"/usr": DISK}) == {}
    assert len(doubts({"/usr": BIND}, {"/usr": DISK})) == 3
    # A run that didn't look at mounts says nothing of whether they are gone.
    files = privileged("/usr/bin/c")
    baseline = snap(mounts=at({"/usr": DISK}), privileged_files={})
    found = run([], snap(privileged_files=files), baseline=baseline, baseline_snapshot=baseline)
    assert [f.uncertain for f in of(found, "files.privileged")] == [None]
    # One over the kernel's lists says nothing of files.
    assert doubts({"/proc/modules": BIND}, {}) == {}


def test_a_finding_about_files_elsewhere_too_is_not_doubted():
    def doubted(*paths, ref=None):
        found = Finding("x", "x", COMPROMISE, "high", "x", [f"path:{p}" for p in paths])
        found.evidence = [ref] if ref else []
        snapshot = snap(mounts=at({"/usr/lib/x": BIND}))
        context = Context("web01", "b2", [], snapshot, baseline_snapshot=snap(mounts={}))
        doubt_under_mounts(context, [found])
        return found.uncertain is not None

    assert doubted("/usr/lib/x/a", "/usr/lib/x")
    assert doubted("/lib/x/a")  # a link into /usr
    assert not doubted("/usr/lib/x/a", "/usr/bin/c")
    assert not doubted()
    assert doubted(ref={"change": ["b1", "cron", "/usr/lib/x/job:12", "added"]})
    assert doubted(ref={"item": ["cron", "/usr/lib/x/job"]})
    assert not doubted("/usr/lib/x/a", ref={"item": ["cron", "/etc/cron.d/job"]})
    assert not doubted(ref={"event": 3}) and not doubted(ref={"live": ["processes", 5]})


def test_a_mount_made_to_weaken_the_report_makes_it_no_weaker():
    """The finding it is itself outweighs what it takes from those under it."""

    def estimate(mounts, count, before):
        files = privileged(*[f"/usr/{d}/a" for d in ("bin", "lib/x", "share/z")[:count]])
        snapshot = snap(mounts=at(mounts), privileged_files=files)
        baseline = snap(mounts=at(before), privileged_files={})
        found = run([], snapshot, baseline=baseline, baseline_snapshot=baseline)
        return score([f.as_dict() for f in found])["probability"]

    for count in (1, 2, 3):
        alone = estimate({}, count, {})
        for over in (BIND, DISK, mount("/@x", "btrfs", own=True)):
            assert estimate({"/usr": over}, count, {}) > alone
            assert estimate({"/usr": over}, count, {"/usr": over}) == alone
        assert estimate({}, count, {"/usr": DISK}) == alone


# --- The snapshot and the notes ------------------------------------------------------------


def summary(**fields):
    return rec("processes", "process_summary", mounts_complete=True, **fields)


def walk(top="/usr", **fields):
    counts = {"depth": 0, "other_filesystem": fields.pop("other", 0), "pruned": 0}
    return rec(
        "system_files", "walk_summary", top=top, truncated=False, not_descended=counts, **fields
    )


def gaps(tmp_path, *extra, section="privileged_files"):
    return snapshot_of_records(host_records(extra=extra), tmp_path).sections[section].gaps


SENT = summary(system_mounts_complete=True)
AT_X = rec("processes", "system_mount", point="/usr/lib/x", **BIND)


def test_a_mounted_folder_no_longer_makes_the_whole_search_a_gap(tmp_path):
    gap = ["walk of /usr: 1 directories not entered"]
    for kind in ({"other": 1}, {"unseen": 1, "unseen_mounts": 1}):
        left = walk(left_mounts=["/usr/lib/x"], **kind)
        assert gaps(tmp_path, left, AT_X, SENT) == []
        assert gaps(tmp_path, walk(**kind)) == gap  # an older collector
        # Nothing in the table of mounts says why it was left out.
        assert gaps(tmp_path, left, SENT) == gap
        assert gaps(tmp_path, walk(left_mounts=["/usr/lib/xy"], **kind), AT_X, SENT) == gap
        # A list of mounts that wasn't read whole is a finding itself.
        assert gaps(tmp_path, left, summary(system_mounts_complete=False)) == []
    # What couldn't be looked at for another reason.
    some = walk(unseen=3, unseen_mounts=1, left_mounts=["/usr/lib/x/a"])
    assert gaps(tmp_path, some, AT_X, SENT) == ["walk of /usr: 2 directories not entered"]
    many = walk(other=60, left_mounts=["/usr/lib/x"] * 50)
    assert gaps(tmp_path, many, AT_X, SENT) == ["walk of /usr: 10 directories not entered"]


def test_a_mount_that_the_kernels_list_does_not_show(tmp_path):
    """A rootkit hid it, or it was there only while the search passed by."""

    def found(*extra):
        taken = snapshot_of_records(host_records(extra=extra), tmp_path)
        what = [(f.band, f.variant, f.entities, f.summary)
                for f in of(run([], taken), "files.covered")]  # fmt: skip
        return what, taken.sections["privileged_files"].gaps, notes(taken)

    def left(*names, **more):
        fields = {"other": len(names), "left_mounts": list(names)} | more
        return walk(left_system_mounts=list(names), **fields)

    said = "something is mounted over /usr/lib/y, but the kernel's list of mounts doesn't show it"
    one = [("high", "unlisted", ["path:/usr/lib/y"], said)]
    y = left("/usr/lib/y")
    assert found(y, SENT) == (one, [], [])  # nothing is halved for it
    assert found(y, walk(top="/usr/lib", other=1, left_mounts=["/usr/lib/y"],
                         left_system_mounts=["/usr/lib/y"]), SENT)[0] == one  # fmt: skip
    # One that the list has is that finding alone.
    both, gap, _ = found(left("/usr/lib/x", "/usr/lib/y"), AT_X, SENT)
    assert sorted((e[0][5:], v) for _, v, e, _ in both) == [
        ("/usr/lib/x", None), ("/usr/lib/y", "unlisted")] and gap == []  # fmt: skip
    # Elsewhere, or past the names a search gives, it stays a gap.
    other = walk(other=1, left_mounts=["/opt/a"], left_system_mounts=[])
    assert found(other, SENT)[:2] == ([], ["walk of /usr: 1 directories not entered"])
    assert found(left("/usr/lib/y", other=3), SENT)[1] == [
        "walk of /usr: 2 directories not entered"
    ]
    # Nothing to compare with: a list that wasn't read whole, or an older collector.
    cut, gap, _ = found(y, summary(system_mounts_complete=False))
    assert [v for _, v, _, _ in cut] == ["unread"] and gap == []
    assert found(y)[:2] == ([], ["walk of /usr: 1 directories not entered"])


def test_a_file_on_a_network_drive_mounted_in_a_system_folder(tmp_path):
    def left(path, reason="network_filesystem", *more):
        found = rec("cron", "not_examined", path=path, reason=reason)
        return gaps(tmp_path, found, SENT, *more, section="cron")

    assert left("/usr/lib/x/job", "network_filesystem", AT_X) == []
    assert left("/lib/x/job", "network_filesystem", AT_X) == []  # a link into /usr
    assert left("/usr/lib/x", "automount", AT_X) == []
    assert left("/usr/lib/xy", "automount", AT_X) == ["not_examined: /usr/lib/xy"]
    assert left("/usr/lib/x/job") == ["not_examined: /usr/lib/x/job"]
    assert left("/usr/lib/x/job", "hard_linked", AT_X) == ["not_examined: /usr/lib/x/job"]


def test_the_section_holds_the_mounts_and_only_if_they_were_sent(tmp_path):
    disk = rec("processes", "system_mount", point="/usr/lib/x", **DISK)
    taken = snapshot_of_records(host_records(extra=[AT_X, disk, SENT]), tmp_path)
    assert taken.sections["mounts"].items == {
        "/usr/lib/x": {"point": "/usr/lib/x", **BIND},
        "/usr/lib/x #2": {"point": "/usr/lib/x", **DISK},  # another, masked alike
    }
    assert "mounts" not in snapshot_of_records(host_records(), tmp_path).sections


TABLE = """\
22 1 8:1 / / rw - ext4 /dev/sda1 rw
23 22 0:22 / /proc rw - proc proc rw
24 22 0:30 / /sys rw - sysfs sysfs rw
25 22 0:25 / /run rw - tmpfs tmpfs rw
26 22 8:2 / /boot rw - ext4 /dev/sda2 rw
"""


@pytest.mark.parametrize(
    ("line", "found"),
    [
        ("", []),
        ("40 22 8:1 /var/tmp/.x /usr/lib/x rw - ext4 /dev/sda1 rw", ["medium None /usr/lib/x"]),
        ("40 22 8:3 / /opt rw - ext4 /dev/sda3 rw", []),
        ("40 23 8:1 /m /proc/modules rw - ext4 /dev/sda1 rw", ["critical kernel /proc/modules"]),
        ("40 24 0:46 /class/net /sys/class/net rw - sysfs s r", ["critical kernel /sys/class/net"]),
        ("40 23 0:47 / /proc rw - proc proc rw,subset=pid", ["critical kernel /proc"]),
    ],
)  # fmt: skip
def test_from_the_kernels_table_to_the_finding(tmp_path, monkeypatch, line, found):
    """The collector's records, as the snapshot reads them, give what the check looks for."""
    table = tmp_path / "mountinfo"
    table.write_text(TABLE + line + "\n" if line else TABLE)
    monkeypatch.setattr(collector, "_mountinfo", lambda: str(table))
    system = {}
    assert collector.read_mounts(SimpleNamespace(check_time=lambda: None), {}, system)
    sent = [rec("processes", "system_mount", **m) for m in collector.system_mounts(system)]
    taken = snapshot_of_records(host_records(extra=[*sent, SENT]), tmp_path)
    assert [f"{f.band} {f.variant} {f.entities[0][5:]}"
            for f in of(run([], taken), "files.covered")] == found  # fmt: skip


def test_a_damaged_mount_stops_nothing():
    odd = {"/usr/lib/x": {"fstype": "ext4"}, "/usr/lib/y": {"point": 5}}
    snapshot = snap(mounts=odd)
    assert of(run([], snapshot, baseline=snapshot, baseline_snapshot=snapshot), "x") == []
    assert notes(snapshot) == []


def test_a_list_out_of_time_leaves_no_gap(tmp_path):
    limit = rec("processes", "phase_time_limit", phase="mounts", share=0.1)
    unread = summary(system_mounts_complete=False) | {}
    unread["data"] = unread["data"] | {"mounts_complete": False}
    assert gaps(tmp_path, limit, unread, section="listeners") == []


def test_the_notes_name_what_cant_be_seen():
    found = notes(
        snap(mounts=at({"/usr/lib/x": BIND, "/usr": DISK, "/opt": DISK, "/opt/data": DISK,
                     "/boot/efi": DISK, "/var/lib/rpm": DISK, "/proc/modules": BIND,
                     "/efi": mount(fstype="autofs", auto=True)}))
    )  # fmt: skip
    assert found == [
        "mounted over /usr/lib/x: the files that were there can't be seen",
        "not searched: /opt/data, as it is a disk of its own",
        "not searched: /efi, as nothing was using the disk mounted there",
    ]
    assert notes(snap()) == []
    many = notes(snap(mounts=at({f"/usr/lib/{n}": BIND for n in range(MAX_NOTES + 3)})))
    assert len(many) == MAX_NOTES + 1 and many[-1] == "mounted over 3 more places"
