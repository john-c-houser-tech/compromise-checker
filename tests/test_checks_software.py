"""Software change checks (PR 2.6, DESIGN.md §8.11)."""

from datetime import timedelta

import pytest
from test_checks import T0, ev, of, run
from test_checks_live import snap

AT = (T0 + timedelta(minutes=30)).timestamp()


def packages(**items):
    return {
        f"{name} amd64": {"manager": "dpkg", "version": "1.0", "installed": AT, **fields}
        for name, fields in items.items()
    }


def test_installs_removals_and_upgrades_are_grouped():
    before = snap(packages=packages(bash={}, curl={}, oldpkg={}))
    after = snap(
        packages=packages(
            bash={"version": "2.0"},
            curl={},
            **{f"new{n}": {} for n in range(12)},
        )
    )
    found = {f.variant: f for f in of(run([], after, baseline=before), "software.packages")}
    assert found["installed"].band == "low" and found["installed"].summary.startswith("12:")
    assert "and 4 more" in found["installed"].summary
    assert found["removed"].band == "low" and "oldpkg" in found["removed"].summary
    assert found["upgraded"].band == "info" and "bash" in found["upgraded"].summary


RUN = "apt-daily-upgrade.service - Daily apt upgrade and clean activities"


def test_the_automatic_updater_makes_installs_informational():
    before = snap(packages=packages(bash={}))
    after = snap(packages=packages(bash={}, libfoo={}))
    events = [ev("unit.starting", 25, what=RUN), ev("unit.finished", 40, what=RUN)]
    [found] = of(run(events, after, baseline=before), "software.packages")
    assert found.variant == "automatic" and found.band == "info"


@pytest.mark.parametrize(
    "events",
    [
        # The timer starting at boot, not the service running.
        [
            ev(
                "unit.started",
                25,
                what="apt-daily-upgrade.timer - Daily apt upgrade and clean activities",
            )
        ],
        # PackageKit, which apt starts after any install.
        [
            ev("unit.starting", 25, what="packagekit.service - PackageKit Daemon"),
            ev("unit.finished", 40, what="packagekit.service - PackageKit Daemon"),
        ],
        # A run that finished before the install.
        [ev("unit.starting", 0, what=RUN), ev("unit.finished", 10, what=RUN)],
    ],
)
def test_other_things_arent_the_automatic_updater(events):
    before = snap(packages=packages(bash={}))
    after = snap(packages=packages(bash={}, libfoo={}))
    [found] = of(run(events, after, baseline=before), "software.packages")
    assert found.band == "low"


def test_an_undated_install_isnt_automatic_and_installs_are_grouped_by_time():
    before = snap(packages=packages(bash={}))
    later = (T0 + timedelta(days=2)).timestamp()
    after = snap(
        packages=packages(
            bash={}, libfoo={}, undated={"installed": None}, later={"installed": later}
        )
    )
    events = [ev("unit.starting", 25, what=RUN), ev("unit.finished", 40, what=RUN)]
    found = sorted(
        (f.summary, f.band) for f in of(run(events, after, baseline=before), "software.packages")
    )
    assert found == [("1: later", "low"), ("1: libfoo", "info"), ("1: undated", "low")]


def test_attack_tools_and_compilers():
    before = snap(packages=packages(bash={}))
    after = snap(packages=packages(bash={}, nmap={}, gcc={}, htop={}))
    found = {f.variant: f for f in of(run([], after, baseline=before), "software.tools")}
    assert found["attack_tool"].band == "medium" and found["attack_tool"].summary.startswith("nmap")
    assert found["compiler"].band == "low"
    assert set(found) == {"attack_tool", "compiler"}


def test_repositories_and_keys():
    before = snap(software_files={"/etc/apt/sources.list": {"content_sha256": "a"}})
    after = snap(
        software_files={
            "/etc/apt/sources.list": {"content_sha256": "b"},
            "/etc/apt/sources.list.d/x.list": {"content_sha256": "c"},
            "/etc/apt/keyrings/x.gpg": {"sha256": "d", "record": "signing_key"},
        }
    )
    found = sorted(
        (f.variant, f.summary) for f in of(run([], after, baseline=before), "software.repository")
    )
    assert found == [
        ("key", "/etc/apt/keyrings/x.gpg"),
        ("repository", "/etc/apt/sources.list"),
        ("repository", "/etc/apt/sources.list.d/x.list"),
    ]


def _sources(order, more=0, **levels):
    items = {f"[{n}]": {"position": i, "sig_level": levels.get(n)} for i, n in enumerate(order)}
    options = levels.get("options", {"package": "Required", "database": "Optional"})
    items["[options]"] = {"sig_level": options, "more": more}
    return items


def test_pacman_repository_order_and_signatures():
    before = snap(package_sources=_sources(["omarchy", "core", "extra"]))

    def found(after, baseline=before):
        from checker.checks import Context, run_checks
        from checker.snapshot import compare

        now = snap(package_sources=after)
        context = Context(
            host="h",
            bundle_id="b2",
            events=[],
            snapshot=now,
            baseline_id="b0",
            since_baseline=compare(baseline, now),
            since_previous=None,
            earlier_events=list,
            baseline_events=list,
            baseline_snapshot=baseline,
        )
        findings, _ = run_checks(context)
        return sorted((f.band, f.variant, f.summary) for f in of(findings, "software.repository"))

    order = ["omarchy", "core", "extra"]
    assert found(_sources(order)) == []
    # Added above the others: its packages are installed first.
    assert found(_sources(["evil", *order])) == [
        (
            "high",
            "above",
            "[evil] comes before [omarchy], [core], [extra]: its packages are installed first",
        ),
    ]
    assert found(_sources([*order, "mine"])) == [("medium", "repository", "[mine], last")]
    # More repositories than were sent: an added one could be above any of them.
    [(band, variant, _)] = found(_sources([*order, "mine"], more=3))
    assert (band, variant) == ("high", "above")
    # Arch's own repositories moved above Omarchy's: Omarchy's builds stop being installed.
    [(band, variant, summary)] = found(_sources(["core", "omarchy", "extra"]))
    assert (band, variant) == ("medium", "order") and summary.startswith("now [core], [omarchy]")

    # The evidence names the repository that moved, not one an addition left in its place.
    def moved(after):
        from checker.checks import Context, run_checks
        from checker.snapshot import compare

        now = snap(package_sources=after)
        since = compare(before, now)
        context = Context(host="h", bundle_id="b2", events=[], snapshot=now, baseline_id="b0",
                          since_baseline=since, baseline_snapshot=before)  # fmt: skip
        [order] = [f for f in run_checks(context)[0] if f.variant == "order"]
        return order.evidence[0]["change"][2]

    assert moved(_sources(["new", "core", "omarchy", "extra"])) == "[omarchy]"
    # A repository removed: its updates stop.
    assert found(_sources(["omarchy", "extra"])) == [
        ("low", "order", "[core]: its updates no longer come")
    ]
    # Signatures, as pacman merges them: each aspect from the repository, else [options].
    assert found(_sources(order, core={"package": "Optional", "package_trust": "TrustAll"})) == [
        ("high", "signatures", "[core]: package signatures Optional, any key trusted (TrustAll)"),
    ]
    never = {"package": "Never", "database": "Never"}
    assert [v for _, v, _ in found(_sources(order, options=never))] == ["signatures"] * 3
    # A repository that sets only its database level still takes [options]' package level.
    assert ("high", "signatures", "[core]: package signatures Never (from [options])") in found(
        _sources(order, options=never, core={"database": "Required"})
    )
    # ...and one that sets its own package level keeps it.
    assert ("high", "signatures", "[core]: package signatures Never (from [options])") not in found(
        _sources(order, options=never, core={"package": "Required"})
    )
    # Still weak, but less so (Never to Optional): not a new weakening.
    assert (
        found(
            _sources(order, core={"package": "Optional"}),
            baseline=snap(package_sources=_sources(order, core={"package": "Never"})),
        )
        == []
    )
    # A partial collection without the section says nothing was removed.
    assert found({}) == []
    # Arch's own default lets an unsigned database in, not a package: nothing.
    assert found(_sources(order, core={"package": "Required", "database": "Never"})) == []
    # A baseline that didn't read them (an older collector, or not pacman): nothing compared.
    assert found(_sources(["evil", "omarchy"]), baseline=snap()) == []


def test_a_whitelist_rule_for_pacman_conf_doesnt_hide_a_repository_put_first():
    from checker.whitelist import NAMED_ONLY

    assert ("software.repository", "above") in NAMED_ONLY
    assert ("software.repository", "signatures") in NAMED_ONLY
    assert ("software.repository", "package_update") in NAMED_ONLY


def test_pacman_repositories_and_keyring_updates():
    ring = "/usr/share/pacman/keyrings/archlinux.gpg"
    local = "/etc/pacman.d/gnupg/pubring.gpg"
    installed = T0.timestamp()
    before = snap(
        software_files={
            "/etc/pacman.conf": {"content_sha256": "a"},
            ring: {"sha256": "1", "record": "signing_key"},
            local: {"sha256": "1", "record": "signing_key"},
        },
        packages={"archlinux-keyring any": {"version": "20261101-1", "installed": 1}},
    )

    def after(keyring="20261201-1", name="archlinux-keyring", minutes=2, extra=None):
        changed = (T0 + timedelta(minutes=minutes)).isoformat()
        files = {
            "/etc/pacman.conf": {"content_sha256": "b"},
            "/etc/pacman.d/custom.conf": {"content_sha256": "c"},
            ring: {"sha256": "2", "record": "signing_key"},
            local: {"sha256": "2", "record": "signing_key", "ctime": changed},
            **(extra or {}),
        }
        packages = {f"{name} any": {"version": keyring, "installed": installed}}
        if name != "archlinux-keyring":
            packages["archlinux-keyring any"] = {"version": "20261101-1", "installed": 1}
        return snap(software_files=files, packages=packages)

    def found(later):
        return sorted(
            (f.band, f.variant, f.summary.split(" ")[0])
            for f in of(run([], later, baseline=before), "software.repository")
        )

    # The keyring package's update explains its keys and the local ring its hook refreshed.
    assert found(after()) == [
        ("info", "key", local),
        ("info", "key", ring),
        ("medium", "repository", "/etc/pacman.conf"),
        ("medium", "repository", "/etc/pacman.d/custom.conf"),  # an included file pacman reads
    ]
    # An Include can name a file anywhere: pacman reads it all the same.
    mirrors = "/etc/arch-mirrors"
    assert ("medium", "repository", mirrors) in found(
        after(extra={mirrors: {"content_sha256": "m"}})
    )
    # Without one, a changed keyring is a new signing key.
    assert ("medium", "key", local) in found(after(keyring="20261101-1"))
    # The local ring changed long after the update: pacman-key --add by hand.
    assert ("medium", "key", local) in found(after(minutes=300))
    # A key file dropped among the packages' own isn't the update's.
    planted = "/usr/share/pacman/keyrings/evil.gpg"
    assert ("medium", "key", planted) in found(
        after(extra={planted: {"sha256": "e", "record": "signing_key"}})
    )
    # Any other *-keyring package (a local build, a hand-written database entry) explains nothing.
    assert ("medium", "key", local) in found(after(name="x-keyring"))


def test_global_pip_and_npm():
    before = snap(global_packages={"python: requests": {"version": "2.0"}})
    after = snap(
        global_packages={
            "python: requests": {"version": "2.0"},
            "python: impacket": {"version": "0.11"},
            "node: @evil/pkg": {"version": None},
        }
    )
    [found] = of(run([], after, baseline=before), "software.global")
    assert found.summary.startswith("2:") and "package:impacket" in found.entities


def test_a_maintenance_window_covers_package_installs(tmp_path):
    from checker.whitelist import build, read_layer

    path = tmp_path / "w.yaml"
    path.write_text(
        "maintenance:\n  - id: patch\n    start: 2027-01-02T00:00:00Z\n"
        "    end: 2027-01-03T00:00:00Z\n    reason: r\n    owner: o\n    expires: never\n"
    )
    whitelist = build([("host h", str(path), read_layer(path))])
    finding = {
        "check": "software.packages",
        "variant": "installed",
        "band": "low",
        "entities": [],
        "first_seen": (T0 + timedelta(minutes=30)).isoformat(),
        "last_seen": (T0 + timedelta(minutes=40)).isoformat(),
    }
    whitelist.apply([finding], today=T0.date())
    assert finding["band"] == "info" and finding["maintenance"]["window"] == "patch"


def test_an_imported_rpm_key_is_a_new_signing_key_not_a_package():
    before = snap(packages={"gpg-pubkey 0:abcd-1": {"manager": "rpm", "version": "abcd-1"}})
    after = snap(
        packages={
            "gpg-pubkey 0:abcd-1": {"manager": "rpm", "version": "abcd-1"},
            "gpg-pubkey ffff-2": {"manager": "rpm", "version": "ffff-2", "installed": AT},
        }
    )
    results = run([], after, baseline=before)
    assert of(results, "software.packages") == []
    [key] = of(results, "software.repository")
    assert key.variant == "key" and "ffff-2" in key.summary


def test_only_real_changes_to_repository_files_count():
    before = snap(
        software_files={
            "/etc/yum.repos.d/rocky.repo": {"content_sha256": "a", "mtime": 1, "inode": 5},
        }
    )
    after = snap(
        software_files={
            "/etc/yum.repos.d/rocky.repo": {"content_sha256": "a", "mtime": 2, "inode": 9},
            "/etc/yum.repos.d/rocky.repo.rpmnew": {"content_sha256": "b"},
        }
    )
    [found] = of(run([], after, baseline=before), "software.repository")
    assert found.summary.endswith(".rpmnew") and found.band == "low"


def test_nodes_own_npm_isnt_installed_by_hand():
    before = snap(global_packages={})
    after = snap(global_packages={"node: npm": {}, "node: corepack": {}})
    assert of(run([], after, baseline=before), "software.global") == []


def test_package_keys_for_side_by_side_installs(tmp_path):
    from test_snapshot import host_records, rec, snapshot_of_records

    records = host_records(
        extra=[
            rec(
                "software",
                "package",
                manager="rpm",
                name="kernel-core",
                arch="x86_64",
                version="5.14-1",
            ),
            rec(
                "software",
                "package",
                manager="rpm",
                name="kernel-core",
                arch="x86_64",
                version="5.14-2",
            ),
            rec("software", "package", manager="rpm", name="gpg-pubkey", arch=None, version="a-1"),
            rec("software", "package", manager="rpm", name="gpg-pubkey", arch=None, version="b-2"),
            rec("software", "package", manager="dpkg", name="libc6", arch="amd64", version="2.39"),
            rec("software", "package", manager="dpkg", name="libc6", arch="i386", version="2.39"),
        ]
    )
    items = snapshot_of_records(records, tmp_path).sections["packages"].items
    assert len(items) == 6


def test_the_updaters_journal_lines_are_parsed():
    from checker.events import classify

    assert classify(
        "systemd", "Starting apt-daily-upgrade.service - Daily apt upgrade and clean activities..."
    ) == (
        "unit.starting",
        {"what": "apt-daily-upgrade.service - Daily apt upgrade and clean activities"},
    )
    assert classify(
        "systemd", "Finished dnf-automatic-install.service - dnf automatic install updates."
    )[0] == ("unit.finished")


def _unread_log(at, gaps=("packages_pending: /usr/lib/sysimage/rpm/rpmdb.sqlite-wal",), **items):
    """A baseline whose collector couldn't read rpm's log."""
    from checker.snapshot import Section, Snapshot

    meta = {"masking_version": 6, "full": True, "host_time": at.isoformat()}
    section = Section(packages(**items), complete=not gaps, gaps=list(gaps))
    return Snapshot(meta, {"packages": section})


def test_packages_an_older_collector_couldnt_see_are_said_apart():
    """AlmaLinux 10's cloud image: its last packages are only in rpm's log (2026-12-31)."""
    rpm = {"manager": "rpm"}
    before = _unread_log(T0, bash=rpm)
    image = {"manager": "rpm", "installed": (T0 - timedelta(days=20)).timestamp()}
    after = snap(
        packages={
            **packages(bash=rpm, openssl=image, checkpolicy=image, later=rpm),
            "gpg-pubkey 1-2": {"manager": "rpm", "version": "1-2", "installed": image["installed"]},
            "nmap x86_64": {"manager": "rpm", "version": "7", "installed": image["installed"]},
        }
    )

    def judged(baseline, now=after, **more):
        findings = run([], now, baseline=baseline, baseline_snapshot=baseline, **more)
        named = {"installed": "", "unseen": ""}
        for f in of(findings, "software.packages"):
            named[f.variant] = named.get(f.variant, "") + f.summary
        return findings, named["installed"], named["unseen"]

    findings, new, unseen = judged(before)
    assert unseen == "2: checkpolicy, openssl"
    assert "later" in new and "openssl" not in new and "checkpolicy" not in new
    [listed] = [f for f in findings if f.variant == "unseen"]
    # Only what is said of them differs: they weigh what any other installed package does.
    [other] = [f for f in findings if f.variant == "installed" and "later" in f.summary]
    assert listed.band == other.band == "low" and listed.uncertain and other.uncertain
    assert listed.entities == ["package:checkpolicy", "package:openssl"]
    # Root can set an install time: what matters more is said whatever rpm's record says.
    assert [f.variant for f in of(findings, "software.repository")] == ["key"]
    assert any("nmap" in f.summary for f in of(findings, "software.tools")) and "nmap" in new
    # Only for a baseline that said it couldn't read the log, with a time, and rpm's packages.
    whole = _unread_log(T0, gaps=(), bash=rpm)
    other = _unread_log(T0, gaps=("listing_truncated: x",), bash=rpm)
    earlier = _unread_log(T0 - timedelta(days=30), bash=rpm)
    no_time = _unread_log(T0, bash=rpm)
    del no_time.meta["host_time"]
    undated = snap(packages=packages(bash=rpm, openssl={"manager": "rpm", "installed": None}))
    dpkg = snap(packages=packages(bash=rpm, openssl={**image, "manager": "dpkg"}))
    # A collection that can't read it now either is no better informed.
    pending = _unread_log(T0, bash=rpm, openssl=image)
    for baseline, now in (
        (whole, after), (other, after), (earlier, after), (no_time, after),
        (before, undated), (before, dpkg), (before, pending),
    ):  # fmt: skip
        _, new, unseen = judged(baseline, now)
        assert "openssl" in new and not unseen


def test_a_package_a_check_since_would_have_shown_is_new_whatever_its_date_says():
    rpm = {"manager": "rpm"}
    before = _unread_log(T0, bash=rpm)
    image = {"manager": "rpm", "installed": (T0 - timedelta(days=20)).timestamp()}
    now = snap(packages=packages(bash=rpm, openssl=image, backdoor=image))

    def variants(previous):
        found = run(
            [], now, baseline=before, baseline_snapshot=before,
            previous=previous, previous_snapshot=previous,
        )  # fmt: skip
        return {f.variant: f.summary for f in of(found, "software.packages")}

    seen = snap(packages=packages(bash=rpm, openssl=image))
    assert variants(seen) == {"unseen": "1: openssl", "installed": "1: backdoor"}
    many = {f"image{n:02}": image for n in range(45)}
    now = snap(packages=packages(bash=rpm, **many))
    said = variants(None)["unseen"]
    assert "image39" in said and "image40" not in said and said.endswith(" and 5 more")
    now = snap(packages=packages(bash=rpm, openssl=image, backdoor=image))
    # A check that couldn't read the log either can't tell them apart.
    assert variants(before) == {"unseen": "2: backdoor, openssl"}


def test_removals_arent_read_from_an_incomplete_listing():
    from checker.snapshot import Section, Snapshot

    before = snap(packages=packages(bash={}, curl={}))
    after = Snapshot(
        {"masking_version": 6, "full": True},
        {"packages": Section(packages(bash={}), complete=False, gaps=["cut short"])},
    )
    assert [f.variant for f in of(run([], after, baseline=before), "software.packages")] == []


def test_a_directory_in_a_repository_folder_isnt_a_repository():
    before = snap(software_files={})
    after = snap(software_files={"/etc/apt/sources.list.d/sub": {"type": "d"}})
    assert of(run([], after, baseline=before), "software.repository") == []


def test_a_signature_finding_points_at_the_setting_that_changed():
    from checker.checks import Context, run_checks
    from checker.snapshot import compare

    never = {"package": "Never"}
    order = ["omarchy", "core"]
    before = snap(package_sources=_sources(order, options=never, core={"package": "Required"}))

    def refs(after):
        now = snap(package_sources=after)
        since = compare(before, now)
        context = Context(host="h", bundle_id="b2", events=[], snapshot=now, baseline_id="b0",
                          since_baseline=since, baseline_snapshot=before)  # fmt: skip
        found = [f for f in run_checks(context)[0] if f.variant == "signatures"]
        return sorted((f.summary.split(":")[0], f.evidence[0]["change"][2]) for f in found)

    # [core] lost its own Required, [options] was already Never: [core]'s item changed.
    assert refs(_sources(order, options=never, core={"database": "Required"})) == [
        ("[core]", "[core]")
    ]


def test_a_foreign_package_installed_since_the_baseline_is_said_apart():
    def arch(**validation):
        taken = snap(
            packages={
                f"{n} x86_64": {"manager": "pacman", "version": "1.0-1", "installed": AT}
                for n in validation
            }
        )
        taken.live["package_builds"] = {
            f"{n} x86_64": {"built": 1, "validation": v} for n, v in validation.items()
        }
        return taken

    before = arch(bash="pgp", airship="none")
    after = arch(bash="pgp", airship="none", yay="none", stripe="sha256", curl="pgp")
    every = of(run([], after, baseline=before), "software.packages")
    found = {f.variant: f for f in every}
    # Built on the machine (yay): low, said apart, one finding each with its version; the one
    # there at the baseline isn't new. A repository's package with only a checksum (stripe, as
    # Omarchy's offline installer leaves hundreds) is an ordinary install.
    foreign = [f for f in every if f.variant == "foreign"]
    assert [f.summary for f in foreign] == ["1: yay 1.0-1"]
    assert {f.band for f in foreign} == {"low"}
    # A rule names the package, not its version.
    assert [f.entities for f in foreign] == [["package:yay"]]
    assert found["installed"].summary == "2: curl, stripe"
    assert "replaced" not in found  # no baseline snapshot given: nothing to compare


def _arch(when=AT, **validation):
    taken = snap(
        packages={
            f"{n} x86_64": {"manager": "pacman", "version": v[1], "installed": when}
            for n, v in validation.items()
        }
    )
    taken.live["package_builds"] = {
        f"{n} x86_64": {"built": 1, "validation": v[0]} for n, v in validation.items()
    }
    return taken


def test_a_signed_package_replaced_by_a_local_build_is_medium():
    before = _arch(openssh=("pgp", "10.2p1-1"), sudo=("pgp", "1.9.17-1"), yay=("none", "12-1"))
    # The same version rebuilt on the machine (pacman -U), and a newer one: both replaced.
    after = _arch(openssh=("none", "10.2p1-1"), sudo=("none", "1.9.18-1"), yay=("none", "13-1"))
    every = of(run([], after, baseline=before, baseline_snapshot=before), "software.packages")
    replaced = [f for f in every if f.variant == "replaced"]
    assert [(f.band, f.summary) for f in replaced] == [
        ("medium", "1: openssh 10.2p1-1"), ("medium", "1: sudo 1.9.18-1")
    ]  # fmt: skip
    assert [f.entities for f in replaced] == [["package:openssh"], ["package:sudo"]]
    assert "foreign" not in {f.variant for f in every}  # yay was foreign at the baseline too


def test_a_foreign_install_stays_low_in_an_updater_run_or_a_window():
    before = _arch(bash=("pgp", "5.3-1"))
    after = _arch(bash=("pgp", "5.3-1"), yay=("none", "12-1"))
    events = [ev("unit.starting", 25, what=RUN), ev("unit.finished", 40, what=RUN)]
    found = {f.variant: f for f in of(run(events, after, baseline=before), "software.packages")}
    assert found["foreign"].band == "low" and "automatic" not in found


def test_a_broad_rule_doesnt_hide_software_nothing_signed_backs():
    from pydantic import ValidationError

    from checker.whitelist import NAMED_ONLY, Match, matches

    assert ("software.packages", "foreign") in NAMED_ONLY
    assert ("software.packages", "replaced") in NAMED_ONLY
    assert ("software.packages", "omarchy_name") in NAMED_ONLY
    for variant in ("foreign", "replaced", "omarchy_name"):
        with pytest.raises(ValidationError, match="must name the package"):
            Match(check="software.packages", variant=variant)
    # One naming the package hides that package's finding, not another's.
    before = _arch(bash=("pgp", "5.3-1"))
    found = of(run([], _arch(bash=("pgp", "5.3-1"), yay=("none", "12-1")), baseline=before),
               "software.packages")  # fmt: skip
    shown = found[0].as_dict()
    assert matches(Match(check="software.packages", variant="foreign", package="yay"), shown)
    assert not matches(Match(check="software.packages", variant="foreign", package="paru"), shown)
    # It names the variant too: one for software.packages' every variant doesn't hide these.
    assert not matches(Match(check="software.packages", package="yay"), shown)


def test_a_replacement_is_seen_when_the_arch_changes_too():
    before = _arch(openssh=("pgp", "10.2p1-1"))
    after = snap(packages={"openssh any": {"manager": "pacman", "version": "10.2p1-1",
                                           "installed": AT}})  # fmt: skip
    after.live["package_builds"] = {"openssh any": {"built": 2, "validation": "none"}}
    found = {
        f.variant: f
        for f in of(run([], after, baseline=before, baseline_snapshot=before), "software.packages")
    }
    assert found["replaced"].band == "medium" and found["replaced"].summary == "1: openssh 10.2p1-1"
    assert "foreign" not in found  # said once, as the replacement


def test_an_older_baseline_says_replacements_werent_judged():
    from test_checks import Context, compare, run_checks  # noqa: F401

    before = snap(packages=_arch(openssh=("pgp", "1-1")).sections["packages"].items)
    after = _arch(openssh=("none", "1-1"))
    context = Context(
        host="web01", bundle_id="b2", events=[], snapshot=after, baseline_id="b0",
        since_baseline=compare(before, after), since_previous=None,
        earlier_events=lambda: [], baseline_events=lambda: [], baseline_snapshot=before,
    )  # fmt: skip
    findings, _ = run_checks(context)
    assert not [f for f in findings if f.variant == "replaced"]
    assert [g for g in context.gaps if g.startswith("replacement")] == [
        "replacement by a local build not judged for 1 package: the baseline doesn't record how"
        " they were installed (a new baseline does)"
    ]
    # A baseline that records some packages' validation and not others': said for those.
    partial = _arch(openssh=("pgp", "1-1"), sudo=("pgp", "1-1"))
    partial.live["package_builds"]["sudo x86_64"] = {"built": 1, "validation": None}
    after = _arch(openssh=("pgp", "1-1"), sudo=("none", "1-1"))
    context = Context(
        host="web01", bundle_id="b2", events=[], snapshot=after, baseline_id="b0",
        since_baseline=compare(partial, after), since_previous=None,
        earlier_events=lambda: [], baseline_events=lambda: [], baseline_snapshot=partial,
    )  # fmt: skip
    findings, _ = run_checks(context)
    assert not [f for f in findings if f.variant == "replaced"]
    [said] = [g for g in context.gaps if g.startswith("replacement")]
    assert "for 1 package" in said


def test_a_version_cant_read_as_the_checkers_own_count():
    before = _arch(bash=("pgp", "5.3-1"))
    after = _arch(bash=("pgp", "5.3-1"), evil=("none", "1 and 40 more"))
    [found] = of(run([], after, baseline=before), "software.packages")
    assert found.summary == "1: evil 1?and?40?more"


def test_a_foreign_package_rebuilt_for_another_architecture_isnt_new():
    before = _arch(yay=("none", "12-1"))
    after = snap(packages={"yay any": {"manager": "pacman", "version": "12-1", "installed": AT}})
    after.live["package_builds"] = {"yay any": {"built": 2, "validation": "none"}}
    found = of(run([], after, baseline=before, baseline_snapshot=before), "software.packages")
    assert "foreign" not in {f.variant for f in found}


def test_a_replacement_with_only_its_validation_changed_is_new_the_first_time():
    from test_checks import Context, compare, run_checks

    def replaced(previous):
        before = _arch(openssh=("pgp", "10.2p1-1"))
        after = _arch(openssh=("none", "10.2p1-1"))  # the same records, but built on the machine
        context = Context(
            host="web01", bundle_id="b2", events=[], snapshot=after, baseline_id="b0",
            since_baseline=compare(before, after), since_previous=compare(previous, after),
            earlier_events=lambda: [], baseline_events=lambda: [], baseline_snapshot=before,
            previous_snapshot=previous,
        )  # fmt: skip
        [found] = [f for f in run_checks(context)[0] if f.variant == "replaced"]
        return found

    assert replaced(_arch(openssh=("pgp", "10.2p1-1"))).new  # signed last time: new now
    assert not replaced(_arch(openssh=("none", "10.2p1-1"))).new  # already said last time


def test_a_local_build_under_an_omarchy_name_is_medium():
    from test_checks import Context, compare, run_checks
    from test_checks_live import snap as live_snap

    def judged(official, os_id="omarchy", previous=None, baseline_id=None, walker="none"):
        before = _arch(bash=("pgp", "5.3-1"), walker=(walker, "1-1"))
        after = _arch(bash=("pgp", "5.3-1"), walker=(walker, "1-1"), yay=("none", "12-1"))
        if previous == "foreign":
            previous = _arch(bash=("pgp", "5.3-1"), walker=(walker, "1-1"), yay=("none", "12-1"))
        for taken, os in ((before, baseline_id or os_id), (after, os_id), (previous, os_id)):
            if taken is not None:
                taken.sections["host"] = live_snap(host={"os": {"id": os}}).sections["host"]
        context = Context(
            host="web01", bundle_id="b2", events=[], snapshot=after, baseline_id="b0",
            since_baseline=compare(before, after),
            since_previous=compare(previous, after) if previous else None,
            earlier_events=lambda: [], baseline_events=lambda: [], baseline_snapshot=before,
            previous_snapshot=previous, official=official,
        )  # fmt: skip
        found = [f for f in run_checks(context)[0] if f.check == "software.packages"]
        if previous is not None:
            return {(f.variant, f.summary, f.band, f.new) for f in found}, context.gaps
        return {(f.variant, f.summary, f.band) for f in found}, context.gaps

    # walker was there at the baseline (and stays medium while it is); yay is new and has an
    # Omarchy name too: medium, not the low "foreign" one.
    found, gaps = judged({"omarchy_names": {"taken": ["walker", "yay"]}})
    assert found == {
        ("omarchy_name", "1: walker 1-1", "medium"), ("omarchy_name", "1: yay 12-1", "medium")
    }  # fmt: skip
    assert not [g for g in gaps if "Omarchy's package names" in g]
    # Unread, or not checked at all: a gap says so, and yay is the ordinary new local build.
    for official, why in (
        ({"omarchy_names": {"unread": "no network", "transient": True}}, "no network"),
        (None, "verify off, or not run"),
    ):
        found, gaps = judged(official)
        assert found == {("foreign", "1: yay 12-1", "low")}
        [said] = [g for g in gaps if g.startswith("local builds under Omarchy's package names")]
        assert why in said
    # Omarchy at the baseline, saying it is Arch now: still judged as Omarchy.
    before_id = "omarchy"
    found, gaps = judged({"omarchy_names": {"taken": ["yay"]}}, os_id="arch", baseline_id=before_id)
    assert ("omarchy_name", "1: yay 12-1", "medium") in found
    # Reported as a local build last time: not new now (the list is the controller's to read).
    found, _ = judged({"omarchy_names": {"taken": ["yay"]}}, previous="foreign")
    assert found >= {("omarchy_name", "1: yay 12-1", "medium", False)}
    # A repository's package with only a checksum (Omarchy's offline installer) isn't a local
    # build, so its Omarchy name raises nothing.
    found, _ = judged({"omarchy_names": {"taken": ["walker", "yay"]}}, walker="sha256")
    assert ("omarchy_name", "1: walker 1-1", "medium") not in found
    # Not Omarchy: not asked, nothing said.
    found, gaps = judged(None, os_id="arch")
    assert found == {("foreign", "1: yay 12-1", "low")}
    assert not [g for g in gaps if "Omarchy's package names" in g]


def test_a_checksum_only_package_replaced_by_a_local_build_is_medium_too():
    # Put in by Omarchy's offline installer (a repository's, checksum only), then rebuilt here.
    before = _arch(sudo=("sha256", "1.9.17-1"))
    after = _arch(sudo=("none", "1.9.17-1"))
    found = of(run([], after, baseline=before, baseline_snapshot=before), "software.packages")
    assert [(f.variant, f.band) for f in found] == [("replaced", "medium")]


def test_an_omarchy_name_is_said_at_the_first_collection_too():
    from test_checks import Context, run_checks
    from test_checks_live import snap as live_snap

    def first(official, previous=None):
        taken = _arch(bash=("pgp", "5.3-1"), yay=("none", "12-1"))
        taken.sections["host"] = live_snap(host={"os": {"id": "omarchy"}}).sections["host"]
        context = Context(
            host="web01", bundle_id="b1", events=[], snapshot=taken, baseline_id=None,
            since_baseline=None, since_previous=None, earlier_events=lambda: [],
            baseline_events=lambda: [], official=official, previous_snapshot=previous,
        )  # fmt: skip
        findings, ran = run_checks(context)
        [status] = [r["status"] for r in ran if r["check"] == "software.packages"]
        found = [(f.variant, f.band, f.summary) for f in findings if f.check == "software.packages"]
        if previous is not None:
            return [f.new for f in findings if f.check == "software.packages"]
        return status, found, context.gaps

    status, found, _ = first({"omarchy_names": {"taken": ["yay"]}})
    assert status == "ran" and found == [("omarchy_name", "medium", "1: yay 12-1")]
    # Nothing else needs a baseline: no installs or removals at the first collection.
    status, found, gaps = first({"omarchy_names": {"unread": "no network", "transient": True}})
    assert found == [] and any("no network" in g for g in gaps)

    # A collection taken again as the baseline: what the previous one already had isn't new.
    names = {"omarchy_names": {"taken": ["yay"]}}
    assert first(names, previous=_arch(yay=("none", "12-1"))) == [False]
    assert first(names, previous=_arch(yay=("pgp", "12-1"))) == [True]
