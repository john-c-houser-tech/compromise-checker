"""A checked machine's family of distributions, from its os-release (checker.family, A.1)."""

import pytest

from checker import family


@pytest.mark.parametrize(
    ("os_item", "expected"),
    [
        ({"id": "ubuntu", "id_like": "debian"}, ("ubuntu", "dpkg", True)),
        ({"id": "rocky", "id_like": "rhel centos fedora"}, ("rocky", "rpm", True)),
        ({"id": "almalinux", "id_like": "rhel centos fedora"}, ("almalinux", "rpm", True)),
        ({"id": "rhel", "id_like": "fedora"}, ("rhel", "rpm", True)),
        ({"id": "arch"}, ("arch", "pacman", True)),
        ({"id": "omarchy", "id_like": "arch", "version_id": "4.6.1"}, ("omarchy", "pacman", True)),
        # os-release's own keys work too, as the collector records them
        ({"ID": "omarchy", "ID_LIKE": "arch"}, ("omarchy", "pacman", True)),
        # derivatives: placed by ID_LIKE, not tested
        ({"id": "endeavouros", "id_like": "arch"}, ("endeavouros", "pacman", False)),
        ({"id": "linuxmint", "id_like": "ubuntu debian"}, ("linuxmint", "dpkg", False)),
        ({"id": "ol", "id_like": "fedora"}, ("ol", None, False)),
        # any tested system's ID places a derivative, not only the families' first members
        ({"id": "x", "id_like": "rocky"}, ("x", "rpm", False)),
        ({"id": "x", "id_like": "almalinux"}, ("x", "rpm", False)),
        ({"id": "x", "id_like": "omarchy arch"}, ("x", "pacman", False)),
        ({"id": "debian"}, ("debian", None, False)),
        ({}, (None, None, False)),
        (None, (None, None, False)),
    ],
)
def test_the_family_comes_from_id_then_id_like(os_item, expected):
    found = family.system(os_item)
    assert (found.id, found.family, found.tested) == expected


def test_case_and_odd_values_are_handled():
    assert family.system({"id": "Omarchy"}).family == "pacman"
    assert family.system({"id": 7, "id_like": ["arch"]}) == family.System(None, None, False)
    # a word that isn't a plain name is ignored rather than trusted
    assert family.system({"id": "x", "id_like": "arch\x1b[31m"}).family is None


def test_names_for_the_report():
    assert family.system({"id": "omarchy"}).name == "Omarchy"
    assert family.system({"id": "endeavouros", "id_like": "arch"}).name == "endeavouros"
    assert family.system({}).name == "an unknown system"


def test_coverage_says_what_isnt_checked():
    gaps = lambda os_item: family.coverage_gaps(family.system(os_item))  # noqa: E731
    assert gaps({"id": "ubuntu"}) == []
    assert gaps({"id": "rocky"}) == []
    # nothing said about a system that wasn't recorded: "not collected" says that
    assert gaps(None) == [] and gaps({}) == []
    # Arch and Omarchy: their packages are checked against signed ones (A.4b)
    assert gaps({"id": "omarchy", "id_like": "arch"}) == [] and gaps({"id": "arch"}) == []
    # a derivative's own repositories and keys aren't Arch's
    [derived] = gaps({"id": "endeavouros", "id_like": "arch"})
    assert derived == (
        "system not tested: endeavouros, in the Arch family: its checks may misjudge it;"
        " packages aren't checked against signed ones"
    )
    [mint] = gaps({"id": "linuxmint", "id_like": "ubuntu debian"})
    assert mint.startswith("system not tested: linuxmint, in the Ubuntu family")
    assert mint.endswith("packages aren't checked against signed ones")
    # Debian has dpkg, whose own checks run: only the signed-package check is missing
    [debian] = gaps({"id": "debian"})
    assert debian == "system not tested: debian, so packages aren't checked against signed ones"


def test_every_gap_fits_the_cli_and_fleet_width():
    longest = "a" * 64
    for os_item in (
        {"id": longest},
        {"id": longest, "id_like": "arch"},
        {"id": longest, "id_like": "ubuntu"},
    ):
        for gap in family.coverage_gaps(family.system(os_item), ["dpkg", "rpm", "pacman"]):
            assert len(gap) <= 200, gap


def test_a_system_whose_package_records_disagree_is_said():
    gaps = family.coverage_gaps
    ubuntu = family.system({"id": "ubuntu"})
    assert gaps(ubuntu, ["dpkg"]) == []
    [said] = gaps(ubuntu, ["pacman"])
    assert said == (
        "system and packages disagree: Ubuntu says it is in the Ubuntu family, but its package"
        " records are pacman's"
    )
    # Both present (an rpm database on an Ubuntu machine, say): its own is there, nothing said.
    assert gaps(ubuntu, ["dpkg", "rpm"]) == []
    # No package records at all: the packages gap says that, not this one.
    assert gaps(ubuntu, []) == []
    # An unknown system in no family has nothing to disagree with.
    assert gaps(family.system({"id": "nixos"}), ["pacman"])[0].startswith("system not tested")
    # A manager that isn't a family is ignored.
    assert gaps(ubuntu, ["dpkg", "flatpak"]) == []


def test_the_gaps_have_words_and_dont_count_as_seeing_less():
    from checker import fleet
    from checker.web.finding_words import gap_words

    [derived] = family.coverage_gaps(family.system({"id": "cachyos", "id_like": "arch"}))
    assert gap_words(derived) == derived  # shown as it is: its words differ by system
    # An analysis from before A.4b still carries this one.
    arch = (
        "Arch family checks in progress: pacman's packages aren't checked against signed ones yet"
    )
    assert gap_words(arch) != arch  # in words for the web page
    for gap in (derived, arch):
        assert gap.startswith(fleet._NOT_HIDING)
    [mismatch] = family.coverage_gaps(family.system({"id": "ubuntu"}), ["pacman"])
    assert gap_words(mismatch) != mismatch


def test_assess_reads_the_system_from_the_snapshot():
    from types import SimpleNamespace

    from checker.assess import system_gaps

    host = SimpleNamespace(items={"os": {"id": "omarchy", "id_like": "arch"}})
    assert system_gaps(SimpleNamespace(sections={"host": host})) == family.coverage_gaps(
        family.system({"id": "omarchy"})
    )
    assert system_gaps(SimpleNamespace(sections={})) == []
    # The package records' managers come from the packages section.
    packages = SimpleNamespace(items={"bash amd64": {"manager": "dpkg"}, "odd": "not a dict"})
    ubuntu = SimpleNamespace(items={"os": {"id": "arch"}})
    [mismatch] = system_gaps(SimpleNamespace(sections={"host": ubuntu, "packages": packages}))
    assert mismatch.startswith("system and packages disagree: Arch Linux says")


def test_foreign_packages_are_listed_and_fit_the_gap():
    from types import SimpleNamespace

    from checker.assess import system_gaps

    packages = SimpleNamespace(items={
        "yay x86_64": {"version": "12.5-1"}, "bash x86_64": {"version": "5.3-1"},
        "odd x86_64": "not a dict",
    })  # fmt: skip
    taken = SimpleNamespace(
        sections={"host": SimpleNamespace(items={"os": {"id": "omarchy"}}), "packages": packages},
        live={"package_builds": {
            "yay x86_64": {"built": 1, "validation": "none"},
            "bash x86_64": {"built": 1, "validation": "pgp"},
            "odd x86_64": {"validation": "none"},
            "unknown x86_64": {"built": 1},  # not recorded: not counted
        }},
    )  # fmt: skip
    assert family.foreign_packages(taken) == {"odd x86_64": None, "yay x86_64": "12.5-1"}
    [gap] = system_gaps(taken)
    assert gap == (
        "checked on the machine only: 2 packages built on the machine or installed from a file,"
        " which nothing signed backs (odd (no version), yay 12.5-1)"
    )
    # Many, or one long name: as many as fit, never past the width.
    many = family.foreign_gap({f"p{n:02} x86_64": "1.0-1" for n in range(40)})[0]
    assert len(many) <= family.MAX_GAP and many.endswith(" more)")
    long = family.foreign_gap({"x" * 150 + " x86_64": "1-1"})[0]
    assert len(long) <= family.MAX_GAP and long.endswith("1 not named here)")
    assert family.foreign_gap({}) == []
    from checker import fleet

    assert gap.startswith(fleet._NOT_HIDING)  # the machine's own, not something it hid


def test_a_foreign_name_cant_read_as_the_checkers_own_words():
    [gap] = family.foreign_gap({"evil x86_64": "1 incomplete: x"})
    assert gap.endswith("(evil 1?incomplete:?x)")
    from checker import fleet

    assert not fleet._reduces_coverage(gap)


def test_only_pacman_s_none_is_a_local_build():
    # Omarchy's offline installer leaves hundreds of Arch's packages with a checksum only: a
    # repository's, not the machine's own.
    assert family.local_build("none")
    assert not family.local_build("sha256")
    assert not family.local_build("pgp")
    assert not family.local_build("sha256 pgp")
    assert not family.local_build("md5")
    assert not family.local_build("none sha256")
    assert not family.local_build("") and not family.local_build(None)
