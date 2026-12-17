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
    assert family.coverage_gap(family.system({"id": "ubuntu"})) is None
    assert family.coverage_gap(family.system({"id": "rocky"})) is None
    arch = family.coverage_gap(family.system({"id": "omarchy", "id_like": "arch"}))
    assert arch.startswith("Arch family: packages")
    assert "isn't tested" not in arch
    derived = family.coverage_gap(family.system({"id": "endeavouros", "id_like": "arch"}))
    assert derived.startswith("endeavouros is in the Arch family but isn't tested")
    assert "Arch family: packages" in derived
    unknown = family.coverage_gap(family.system({"id": "debian"}))
    assert unknown.startswith("debian isn't a system the checker knows")
    mint = family.coverage_gap(family.system({"id": "linuxmint", "id_like": "ubuntu debian"}))
    assert mint.startswith("linuxmint is in the Ubuntu family but isn't tested")
