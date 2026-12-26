"""The general pack proof's planning and judging (the servers are only in the real run)."""

import importlib.util
import sys
from pathlib import Path

import pytest

from checker.packs.format import read

HERE = Path(__file__).parent / "integration"
sys.path.insert(0, str(HERE))  # it imports readonly_proof beside it
_spec = importlib.util.spec_from_file_location("pack_proof", HERE / "pack_proof.py")
pp = importlib.util.module_from_spec(_spec)
sys.modules["pack_proof"] = pp
_spec.loader.exec_module(pp)

PACK = """
format: 1
id: demo-2026-10
version: 1
title: A demo
published: 2026-11-01
cves: [CVE-2026-0001]
exposure:
  window_start: 2026-10-22T00:00:00Z
  likelihood_ratio: 3
  other_builds: {other}
  packages:
    - release: "ubuntu:24.04"
      binary_names: ["demo", "libdemo1"]
      versions: "1.1.0-2build*"
      fixed: "1.1.0-2ubuntu0.1"
      source: "https://ubuntu.com/security/notices/USN-0001-1"
    - release: "ubuntu:24.04"
      binary_names: ["demo", "libdemo1"]
      versions: "1.1.0-2ubuntu*"
      fixed: "1.1.0-2ubuntu0.1"
      source: "https://ubuntu.com/security/notices/USN-0001-1"
    - release: "ubuntu:26.10"
      binary_names: ["demo"]
      versions: "1.2.0-4"
      fixed: "1.2.0-4ubuntu0.1"
      source: "https://ubuntu.com/security/notices/USN-0001-1"
    - release: "rhel:9"
      binary_names: ["demo", "libdemo"]
      versions: "*.el9*"
      fixed: "1.0.9-10.el9_8.1"
      source: "https://access.redhat.com/errata/RHSA-2026:0001"
    - release: "rhel:9"
      binary_names: ["nodejs"]
      versions: "26.*"
      fixed: null
      source: "https://access.redhat.com/security/cve/CVE-2026-0001"
    - release: "rhel:9"
      binary_names: ["nodejs", "npm"]
      versions: "27.*"
      fixed: "1:27.1.0-2.el9"
      source: "https://access.redhat.com/security/cve/CVE-2026-0001"
    - release: "rhel:9"
      binary_names: ["ruby"]
      versions: "3.3.*module?el9*"
      fixed: "3.3.9-1.module+el9.8.0"
      source: "https://access.redhat.com/security/cve/CVE-2026-0001"
remediation: [Update demo.]
references: ["https://ubuntu.com/security/CVE-2026-0001"]
"""


def pack(other="cant_judge"):
    try:
        return read(PACK.replace("{other}", other).encode())
    except Exception as exc:  # the demo must stay a valid pack
        pytest.fail(f"the demo pack doesn't read: {exc}")


MADISON = """\
      demo | 1.1.0-2ubuntu0.1 | http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
      demo | 1.1.0-2ubuntu0.1 | http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
      demo | 1.1.0-2build2 | http://archive.ubuntu.com/ubuntu noble/main amd64 Packages
      demo | 1.1.0-2build2 | http://archive.ubuntu.com/ubuntu noble/main Sources
  libdemo1 | 1.1.0-2ubuntu0.1 | http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
  libdemo1 | 1.1.0-2build2 | http://archive.ubuntu.com/ubuntu noble/main amd64 Packages
"""


def test_releases_get_one_image_each_and_the_rest_are_named():
    have, missing = pp.plan(pack())
    assert have == {"ubuntu:24.04": "ubuntu24.04", "rhel:9": "rocky9"}
    assert missing == ["ubuntu:26.10"]
    assert pp.plan(pack(), alma=True)[0]["rhel:9"] == "alma9"


def test_groups_are_the_names_entries_share():
    found = pp.groups(pack(), "rhel:9")
    assert [g.names for g in found] == [("demo", "libdemo"), ("nodejs", "npm"), ("ruby",)]
    assert [g.has_fix for g in found] == [True, True, True]
    assert [g.module for g in found] == [False, False, True]


def test_a_group_is_judged_on_its_own_entries():
    whole = pack()
    group = pp.groups(whole, "rhel:9")[1]
    alone = pp.only(whole, group)
    assert [e.versions for e in alone.exposure.packages] == ["26.*", "27.*"]
    assert alone.id == whole.id and alone.exposure.other_builds == "cant_judge"
    assert len(whole.exposure.packages) == 7  # the pack itself is untouched


def test_madison_keeps_binaries_once():
    assert pp.parse_madison(MADISON) == {
        "demo": ["1.1.0-2ubuntu0.1", "1.1.0-2build2"],
        "libdemo1": ["1.1.0-2ubuntu0.1", "1.1.0-2build2"],
    }


def test_repoquery_drops_a_zero_epoch_and_keeps_a_real_one():
    text = "demo 0:1.0.9-10.el9_8.1\n\ndemo 0:1.0.9-7.el9_5\nnodejs 1:26.1.0-1.el9\n"
    assert pp.parse_repoquery(text) == {
        "demo": ["1.0.9-10.el9_8.1", "1.0.9-7.el9_5"],
        "nodejs": ["1:26.1.0-1.el9"],
    }


def test_the_last_vulnerable_and_the_first_fixed_are_chosen():
    group = pp.groups(pack(), "rhel:9")[0]
    offered = {"demo": ["1.0.9-10.el9_8.1", "1.0.9-7.el9_5", "1.0.9-11.el9_8", "1.0.9-6.el9"]}
    choice = pp.choose(pack(), group, offered)
    assert (choice.vulnerable, choice.fixed) == ("1.0.9-7.el9_5", "1.0.9-10.el9_8.1")
    assert (choice.uncovered, choice.unjudged) == ([], [])


def test_offered_builds_the_pack_cant_judge_or_doesnt_cover_are_listed():
    group = pp.groups(pack(), "ubuntu:24.04")[0]
    offered = pp.parse_madison(MADISON) | {"libdemo1": ["1.1.0-1", "1.1.0-2build2"]}
    choice = pp.choose(pack(), group, offered)
    assert (choice.vulnerable, choice.fixed) == ("1.1.0-2build2", "1.1.0-2ubuntu0.1")
    assert choice.unjudged == ["libdemo1 1.1.0-1 is offered and reads can't judge"]
    assert choice.uncovered == []
    quiet = pp.choose(pack("not_affected"), group, offered)
    assert quiet.uncovered == [
        "libdemo1 1.1.0-1 is offered, no pattern matches it, and the pack reads that as"
        " not affected (other_builds): check it isn't affected"
    ]
    assert quiet.unjudged == []


def test_no_fix_offered_and_nothing_offered():
    group = pp.groups(pack(), "rhel:9")[1]
    choice = pp.choose(pack(), group, {"nodejs": ["1:26.1.0-1.el9"]})
    assert (choice.vulnerable, choice.fixed) == ("1:26.1.0-1.el9", None)
    assert choice.looks == ["the pack's fix 1:27.1.0-2.el9 for nodejs isn't offered by the archive"]
    assert pp.choose(pack(), group, {}) == pp.Choice()


def test_the_fix_boundary_is_listed_when_it_cant_be_seen_whole():
    group = pp.groups(pack(), "rhel:9")[0]
    offered = {"demo": ["1.0.9-7.el9_5", "1.0.9-12.el9_8"]}  # the fix itself is gone
    choice = pp.choose(pack(), group, offered)
    assert (choice.vulnerable, choice.fixed) == ("1.0.9-7.el9_5", "1.0.9-12.el9_8")
    assert choice.looks == ["the pack's fix 1.0.9-10.el9_8.1 for demo isn't offered by the archive"]
    between = {"demo": ["1.0.9-7.el9_5", "1.0.9-8", "1.0.9-10.el9_8.1"]}  # an unjudged build
    looks = pp.choose(pack(), group, between).looks
    assert looks == ["demo builds between 1.0.9-7.el9_5 and 1.0.9-10.el9_8.1 read neither"]


def test_versions_that_cant_be_read_are_left_out_of_the_order():
    assert pp._sorted("rpm", ["1.0-2.el9", "1.0-10.el9", "1.0-1.el9"]) == [
        "1.0-1.el9", "1.0-2.el9", "1.0-10.el9",
    ]  # fmt: skip
    assert pp._sorted("dpkg", ["1.0-1", "bad version", "0.9-1"]) == ["0.9-1", "1.0-1"]


def test_listing_lists_every_build_without_dnf4_only_flags():
    apt = pp.listing("ubuntu:24.04", ("demo", "lib demo"))
    assert 'apt-cache madison "$n"' in apt and "'lib demo'" in apt
    dnf = pp.listing("rhel:10", ("demo",))
    assert (
        "repoquery --arch x86_64,noarch --qf '%{name} %{epoch}:%{version}-%{release}\\n' demo"
        in dnf
    )
    assert "--showduplicates" not in dnf


def seen(status, judged):
    return {"exposure": {"status": status}, "judged": judged}


def test_a_stage_needs_every_package_at_the_version_and_the_verdict():
    good = pp.Result("rhel:9")
    judged = {
        "demo x86_64": ("1.0-1.el9", "vulnerable"),
        "libdemo x86_64": ("1.0-1.el9", "vulnerable"),
    }
    pp.expect_stage(good, "s", seen("vulnerable", judged), "1.0-1.el9", "vulnerable")
    assert not good.failed and len(good.passed) == 4
    bad = pp.Result("rhel:9")
    judged = {"demo x86_64": ("1.0-1.el9", "vulnerable"), "demo i686": ("1.0-2.el9", "fixed")}
    pp.expect_stage(bad, "s", seen("vulnerable", judged), "1.0-1.el9", "vulnerable")
    assert "s: installed at 1.0-1.el9" in bad.failed
    assert "s: demo i686 reads vulnerable" in bad.failed
    assert any(line.startswith("s: saw status vulnerable") for line in bad.failed)
    nothing = pp.Result("rhel:9")
    pp.expect_stage(nothing, "s", seen("fixed", {}), "1.0-1.el9", "fixed")
    assert nothing.failed[0] == "s: installed at 1.0-1.el9"


def test_install_downgrades_with_each_managers_syntax():
    apt = pp.install("ubuntu:24.04", ["demo", "libdemo1"], "1.1.0-2build2")
    assert "install --no-remove --allow-downgrades demo=1.1.0-2build2 libdemo1=1.1.0-2build2" in apt
    dnf = pp.install("rhel:9", ["nodejs"], "1:26.1.0-1.el9")
    assert "$DNF install nodejs-1:26.1.0-1.el9" in dnf and "allowerasing" not in dnf


def test_the_report_says_what_wasnt_proved():
    good = pp.Result("ubuntu:24.04", passed=["x"])
    partial = pp.Result("rhel:9", passed=["x"], unproved=["nodejs: fixed not proved"])
    none = pp.Result("ubuntu:26.10", unproved=["no image for this release"])
    bad = pp.Result("rhel:10", passed=["x"], failed=["y"])
    assert [pp.verdict(r) for r in (good, partial, none, bad)] == [
        "PASS", "NEEDS A LOOK", "NEEDS A LOOK", "FAIL",
    ]  # fmt: skip
    assert pp.report([good]) == 0
    assert pp.report([good, partial]) == 2
    assert pp.report([good, partial, bad]) == 1


def test_another_groups_vulnerable_package_doesnt_reach_this_groups_verdict():
    from datetime import UTC, datetime

    from checker.packs.exposure import judge

    whole = pack()
    rocky = {"os": {"id": "rocky", "version_id": "9.6"}}
    installed = {
        "demo x86_64": {"manager": "rpm", "version": "1.0.9-10.el9_8.1"},  # fixed
        "nodejs x86_64": {"manager": "rpm", "version": "1:26.1.0-1.el9"},  # no fix: vulnerable
    }
    now = datetime(2026, 11, 8, tzinfo=UTC)
    assert judge(whole, rocky, installed, [], now).status == "vulnerable"
    alone = pp.only(whole, pp.groups(whole, "rhel:9")[0])
    assert judge(alone, rocky, installed, [], now).status == "fixed"


def test_prove_creates_one_server_and_deletes_it_in_finally():
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(pp.prove))
    source = inspect.getsource(pp.prove)
    assert source.count("_create_server(") == 1
    assert source.count("for group in groups(") == 1
    tries = [n for n in ast.walk(tree) if isinstance(n, ast.Try) and n.finalbody]
    assert any("api.delete" in ast.unparse(t.finalbody) for t in tries)


def test_the_groups_others_left_as_they_were_are_in_the_summary():
    result = pp.Result("ubuntu:24.04")
    state = seen("vulnerable", {"demo amd64": ("1.1.0-2ubuntu0.1", "fixed")})
    state["rest"] = {"libdemo1 amd64": ("1.1.0-2build2", "vulnerable")}
    pp.expect_stage(result, "s", state, "1.1.0-2ubuntu0.1", "fixed")
    assert "s: the host reads fixed" in result.failed
    saw = next(line for line in result.failed if line.startswith("s: saw"))
    assert "left as they were {'libdemo1 amd64': ('1.1.0-2build2', 'vulnerable')}" in saw


def test_server_scripts_run_strict_without_start_up_files():
    import shlex

    command = pp.proof.strict("echo 'a b'; false")
    assert shlex.split(command) == [
        "bash",
        "--norc",
        "--noprofile",
        "-eu",
        "-c",
        "echo 'a b'; false",
    ]
    assert command.startswith("bash --norc --noprofile -eu -c ")  # long options before -eu


def test_a_groups_cleanup_takes_only_what_it_added():
    before = "openssh-server\nlibbrotli1\npython3\n"
    after = "openssh-server\nlibbrotli1\npython3\naspnetcore-runtime-6.0\ndotnet-host\n"
    assert pp.added(before, after) == ["aspnetcore-runtime-6.0", "dotnet-host"]
    assert pp.added(before, before) == []
    # dpkg --purge and rpm -e refuse to take a package something else needs
    assert pp.remove("ubuntu:22.04", ["a", "b"]).splitlines()[-1] == "dpkg --purge a b"
    assert pp.remove("rhel:9", ["aspnetcore-runtime-8.0"]) == "rpm -e aspnetcore-runtime-8.0\n"


def test_installed_lists_every_state_but_gone_and_fails_loudly():
    dpkg = pp.installed("ubuntu:24.04")
    assert dpkg.startswith("set -o pipefail;")
    assert '$1 != "not-installed" && $1 != "config-files"' in dpkg
    assert pp.installed("rhel:10").startswith("set -o pipefail; rpm -qa")
    assert "apt-daily-upgrade.service" in pp.settle("ubuntu:22.04")


class FakeShell:
    """Answers the cleanup's scripts: installed listings in turn, and records removals."""

    def __init__(self, listings, fail_remove=False):
        self.listings, self.fail_remove, self.removed = list(listings), fail_remove, []

    async def __call__(self, script):
        if "dpkg --purge" in script or script.startswith("rpm -e"):
            if self.fail_remove:
                raise RuntimeError("on the server: dependency problems")
            self.removed.append(script)
            return ""
        return self.listings.pop(0)


def _tidy(listings, **kw):
    import asyncio

    shell = FakeShell(listings, **kw)
    return asyncio.run(pp.tidy(shell, "ubuntu:22.04", "sshd\npython3\n")), shell


def test_tidy_takes_away_what_was_added_and_keeps_a_kernel():
    problems, shell = _tidy(
        ["sshd\npython3\ndotnet-host\nlinux-image-6.8.0-50-generic\n",
         "sshd\npython3\nlinux-image-6.8.0-50-generic\n"]
    )  # fmt: skip
    assert problems == [] and shell.removed == [
        "export DEBIAN_FRONTEND=noninteractive\ndpkg --purge dotnet-host\n"
    ]


def test_tidy_says_when_something_already_there_went():
    problems, _ = _tidy(["sshd\npython3\ndotnet-host\n", "sshd\n"])
    assert problems == ["something already there is gone: python3"]


def test_tidy_says_when_it_couldnt_or_left_some():
    # a refused removal still gets the check after it (dpkg may have taken some)
    problems, _ = _tidy(
        ["sshd\npython3\ndotnet-host\n", "sshd\npython3\ndotnet-host\n"], fail_remove=True
    )
    assert problems[0].startswith("couldn't take away all it added: on the server")
    assert problems[1] == "left behind (the next group may meet them): dotnet-host"
    problems, _ = _tidy(["sshd\npython3\ndotnet-host\n", "sshd\npython3\ndotnet-host\n"])
    assert problems == ["left behind (the next group may meet them): dotnet-host"]


def test_each_group_is_settled_and_tidied():
    import inspect

    source = inspect.getsource(pp.prove)
    assert (
        "await shell(settle(release))" in source and "await tidy(shell, release, before)" in source
    )


def test_kernels_are_kept_and_nothing_else_by_mistake():
    kept = ("linux-image-6.8.0-50-generic", "linux-modules-extra-6.8.0-50-generic",
            "kernel", "kernel-core", "kernel-modules")  # fmt: skip
    for name in kept:
        assert pp._KEEP.match(name), name
    for name in ("linux-libc-dev", "kernelshark", "dotnet-host", "linux-tools-common"):
        assert not pp._KEEP.match(name), name


def test_tidy_on_rhel_uses_rpm():
    import asyncio

    shell = FakeShell(["openssh\npython3\naspnetcore-runtime-8.0\n", "openssh\npython3\n"])
    problems = asyncio.run(pp.tidy(shell, "rhel:9", "openssh\npython3\n"))
    assert problems == [] and shell.removed == ["rpm -e aspnetcore-runtime-8.0\n"]


def test_a_listing_that_fails_is_the_groups_failure():
    import asyncio

    class Broken(FakeShell):
        async def __call__(self, script):
            raise RuntimeError("on the server: dpkg-query: error")

    problems = asyncio.run(pp.tidy(Broken([]), "ubuntu:22.04", "sshd\n"))
    assert problems == ["couldn't list what it added: on the server: dpkg-query: error"]


ARCH = """
    - release: arch
      binary_names: ["demo", "demo-libs"]
      fixed: "1:8.5.12-1"
      source: "https://archive.archlinux.org/packages/d/demo/"
    - release: arch
      binary_names: ["demo"]
      fixed: "8.5.12-1.1"
      repository: omarchy
      source: "https://example.org/omarchy"
remediation:"""


def arch_pack(other="cant_judge", entries=ARCH):
    return read(PACK.replace("{other}", other).replace("\nremediation:", entries).encode())


def index(name, *versions, kind="x86_64"):
    """An index page as Arch's archive writes it."""
    rows = []
    for v in versions:
        for file in (f"{name}-{v}-{kind}.pkg.tar.zst", f"{name}-{v}-{kind}.pkg.tar.zst.sig"):
            href = file.replace(":", "%3A").replace("+", "%2B")
            rows.append(f'<a href="{href}">{file[:40]}..&gt;</a>  21-Oct-2026 09:01   4M')
    return '<html>\n<a href="../">../</a>\n' + "\n".join(rows) + "\n</pre></body>\n</html>\n"


def test_arch_has_an_image_and_omarchy_s_builds_are_left_for_a_look():
    whole = arch_pack()
    assert pp.plan(whole)[0]["arch"] == "arch" and "arch" in pp.proof.IMAGES
    ours, theirs = pp.groups(whole, "arch")
    assert ours == pp.Group("arch", ("demo", "demo-libs"), True) and ours.unproved is None
    assert theirs.omarchy and "Omarchy's own builds" in theirs.unproved
    assert [e.fixed for e in pp.only(whole, ours).exposure.packages] == ["1:8.5.12-1"]


def test_arch_s_archive_is_read_and_the_builds_beside_the_fix_chosen():
    text = index("demo", "20230101-1", "1:8.5.9-1", "1:8.5.12-1", "1:8.5.11-1", "1:8.5.12+r1-2")
    text += index("demo-libs", "1:8.5.11-1", kind="any") + index("demo", "9.0-1", kind="i686")
    offered = pp.offered_from("arch", text)
    assert offered == {
        "demo": ["20230101-1", "1:8.5.9-1", "1:8.5.11-1", "1:8.5.12-1", "1:8.5.12+r1-2"],
        "demo-libs": ["1:8.5.11-1"],
    }
    whole = arch_pack()
    group = pp.groups(whole, "arch")[0]
    choice = pp.choose(pp.only(whole, group), group, offered)
    assert (choice.vulnerable, choice.fixed) == ("1:8.5.11-1", "1:8.5.12-1")
    assert choice == pp.Choice("1:8.5.11-1", "1:8.5.12-1")
    assert pp.parse_archive(text)["demo-libs", "1:8.5.11-1"] == (
        "https://archive.archlinux.org/packages/d/demo-libs/demo-libs-1:8.5.11-1-any.pkg.tar.zst"
    )


def test_a_long_archive_is_cut_short_in_the_report():
    narrow = ARCH.replace('fixed: "1:8.5.12-1"', 'versions: "1:8.5.*"\n      fixed: "1:8.5.12-1"')
    group = pp.groups(whole := arch_pack("not_affected", narrow), "arch")[0]
    offered = {"demo": [f"7.{n}-1" for n in range(40)] + ["1:8.5.12-1"]}
    lines = pp.choose(pp.only(whole, group), group, offered).uncovered
    assert len(lines) == pp.MAX_LINES + 1 and lines[0].startswith("35 more")
    assert lines[-1].startswith("demo 7.39-1 is offered")
    # Ubuntu's lists stay whole: madison's is short, and newest first.
    group = pp.groups(pack("not_affected"), "ubuntu:24.04")[0]
    offered = {"demo": [f"9.{n}-1" for n in range(9, 0, -1)]}
    assert len(pp.choose(pack("not_affected"), group, offered).uncovered) == 9


def test_an_arch_build_is_installed_signed_or_else_only_recorded():
    address = "https://a/demo-1:2-1.zst"
    script = pp.arch_install(["demo"], [address], False)
    normal, _, record = script.partition(" || ")
    assert normal == "pacman -U --noconfirm https://a/demo-1:2-1.zst 2>&1"
    # What the group installed before a refused build goes first, files and record together.
    assert record.index("pacman -R --noconfirm $had") < record.index("--dbonly")
    assert "--dbonly -dd https://a/demo-1:2-1.zst" in record and pp.RECORD_ONLY[:10] in record
    # Once recorded, the record no longer stops pacman breaking the system (openssl 3.6.1 went
    # in for real over a recorded 3.6.0, 2026-12-25): the group's next is only recorded too.
    only = pp.arch_install(["demo"], [address], True)
    assert only.count("pacman") == 2 and "--dbonly" in only and "||" not in only
    assert not pp.ARCH_KERNEL.fullmatch("linux-firmware")
    assert pp.remove("arch", ["demo"]) == "pacman -R --noconfirm demo\n"
    assert pp.installed("arch") == "pacman -Qq\n"


def test_a_package_the_server_had_is_never_replaced():
    # An older openssh, which pacman takes, refuses every new login until sshd restarts.
    before = "openssh\nlinux\npython\n"
    assert pp.record_only(("openssh",), before) and pp.record_only(("demo", "python"), before)
    assert pp.record_only(("linux-lts", "linux-lts-headers"), before)
    assert not pp.record_only(("demo", "open"), before)


def test_tidy_on_arch_takes_away_a_recorded_kernel_s_headers():
    import asyncio

    calls = []

    async def shell(script):
        calls.append(script)
        return "openssh\nlinux-headers\n" if len(calls) == 1 else "openssh\n"

    assert asyncio.run(pp.tidy(shell, "arch", "openssh\n")) == []
    assert calls[1] == "pacman -R --noconfirm linux-headers\n"


def test_no_server_for_a_release_it_cant_prove(tmp_path, monkeypatch, capsys):
    import asyncio

    ours = ARCH[ARCH.index('    - release: arch\n      binary_names: ["demo"]') :]
    path = tmp_path / "PACK.yaml"
    path.write_text(PACK.replace("{other}", "cant_judge").replace("\nremediation:", "\n" + ours))
    made = []
    monkeypatch.setattr(pp.proof, "linode_token", lambda: made.append(1))
    monkeypatch.setattr(sys, "argv", ["x", "--pack", str(path), "--release", "arch", "--go"])
    assert asyncio.run(pp.main()) == 2 and made == []
    out = capsys.readouterr().out
    assert "0 servers" in out and "look      demo: Omarchy's own builds" in out


def test_a_recorded_group_s_own_versions_are_put_back():
    files = {("demo", "3-1"): "https://a/demo-3", ("demo", "2-1"): "https://a/demo-2"}
    was, now = "bash 5-1\ndemo 3-1\n", "bash 5-1\ndemo 2-1\n"
    back = pp.arch_restore(was, now, ("demo", "demo-libs"), files)
    assert back == "pacman -U --noconfirm --dbonly -dd https://a/demo-3\n"
    assert pp.arch_restore(was, was, ("demo",), {}) == "true\n"
    with pytest.raises(RuntimeError, match="doesn't list the server's own demo 3-1"):
        pp.arch_restore(was, now, ("demo",), {})
    assert pp.arch_restore("bash 5-1\n", now, ("demo",), files) == "true\n"  # tidy takes it


def _listed(tmp_path, code, page):
    """The Arch listing script run with a stand-in for curl."""
    import subprocess

    (tmp_path / "page").write_text(page)
    (tmp_path / "curl").write_text(
        '#!/bin/bash\nwhile [ "$1" != -o ]; do shift; done\n'
        f'cp "{tmp_path}/page" "$2"\nprintf {code}\n'
    )
    (tmp_path / "curl").chmod(0o755)
    return subprocess.run(
        ["/usr/bin/bash", "-eu", "-c", pp.listing("arch", ("demo",))],
        capture_output=True, text=True, env={"PATH": f"{tmp_path}:/usr/bin:/bin"}, timeout=20,
    )  # fmt: skip


def test_a_page_of_the_archive_is_read_whole_or_fails(tmp_path):
    page = index("demo", "1-1")
    assert pp.offered_from("arch", _listed(tmp_path, 200, page).stdout) == {"demo": ["1-1"]}
    gone = _listed(tmp_path, 404, "<html>404</html>")
    assert (gone.returncode, gone.stdout) == (0, "")
    for code, text in ((200, page[:-20]), (503, page)):
        failed = _listed(tmp_path, code, text)
        assert failed.returncode == 1 and "archive.archlinux.org/packages/d/demo/" in failed.stderr
