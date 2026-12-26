"""Any pack's package entries on real servers (decision D5): on one throwaway
Linode per release the pack names, for each group of packages its entries
name, the newest build the vendor's archive still offers that the pack calls
vulnerable is installed and must read vulnerable; then the oldest it calls
fixed is installed and must read fixed. Each group is judged against its own
entries alone, so another group's packages can't change its verdict.

What this proves is that the pack's patterns and fixed versions are read the
way they're meant against the vendor's real builds, through a real collection
and analysis. It can't prove the fix version is the vendor's: the builds are
picked by the pack's own reading, so that is checked against the vendor's
pages by hand (docs/packs.md). What it can see of that is listed for a look:
the pack's fix not among the offered builds, or builds between the two chosen
that read neither. Every other offered build is judged too, and one that
reads can't judge, or that no pattern matches (with other_builds:
not_affected the pack reads it as not affected), is listed for a look.
RHEL module streams aren't proved yet (their builds are hidden until the
stream is enabled), and Rocky and Alma offer only the current minor
release's builds.

Arch's builds come from its package archive, which keeps them all, and pacman
checks their signatures. Arch is rolling, so an older build of something the
server runs on can break it, though pacman takes it (an older openssh refuses
every new login). So only packages the server didn't have are installed. For
one already there, a kernel, or a build pacman refuses, only pacman's record of
it is made, which is what a collection reads. One that conflicts with a package
already there (nginx-mainline with nginx) can't be proved: it fails. Omarchy's
own builds aren't proved: its repository keeps no older ones.

No exploit is run and nothing else is planted: a pack's detections need a
proof of their own, like php2shell_proof.py. The pack is read as a file,
unsigned, so it is proved before it is signed. The servers are deleted
afterwards.

    python tests/integration/pack_proof.py --pack PATH/PACK.yaml          # the plan, no servers
    python tests/integration/pack_proof.py --pack PATH/PACK.yaml --go     # the run

Exit status: 0 everything proved, 1 a failure, 2 nothing failed but something
needs a look (a release with no image, a part that couldn't be proved, an
offered build the pack can't judge). Each run needs its own OK (D5: about a
cent a server, under the plan's $10 cap).
"""

from __future__ import annotations

import argparse
import asyncio
import functools
import re
import shlex
import sys
import tempfile
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import asyncssh
import detection_proof as detection
import readonly_proof as proof

from checker.analysis import snapshot_of
from checker.assess import analyze
from checker.evidence import Store, database_file, initialise, load_config, load_identity
from checker.inventory import Host
from checker.packs.exposure import FIXED, VULNERABLE, Entries, Origins, _state, judge
from checker.packs.format import read
from checker.packs.versions import VersionError, compare

# The image each release is proved on: Rocky Linux for RHEL, unless --alma.
IMAGES = {
    "ubuntu:22.04": "ubuntu22.04",
    "ubuntu:24.04": "ubuntu24.04",
    "ubuntu:26.04": "ubuntu26.04",
    "rhel:9": "rocky9",
    "rhel:10": "rocky10",
    "arch": "arch",
}
ALMA = {"rhel:9": "alma9", "rhel:10": "alma10"}
CENTS_PER_SERVER = 1  # a Nanode's hour, rounded up
QUIET_APT = r"""
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_SUSPEND=1
APT='apt-get -y -q -o DPkg::Lock::Timeout=300'
systemctl disable --now unattended-upgrades apt-daily.timer apt-daily-upgrade.timer || true
"""
QUIET_DNF = r"""
DNF='dnf -y -q --setopt=install_weak_deps=False'
systemctl disable --now dnf-makecache.timer dnf-automatic.timer || true
"""


ARCHIVE = "https://archive.archlinux.org/packages/"
# A build in one of the archive's index pages, by its link.
ARCHIVED = re.compile(r'href="([^"<>]{1,400}\.pkg\.tar\.(?:zst|xz|gz))"')
ARCH_FILE = re.compile(r"(.+)-([^-]+-[^-]+)-(?:x86_64|any)\.pkg\.tar\.[a-z]+")
ARCH_KERNEL = re.compile(r"linux(-lts|-zen|-hardened|-rt|-rt-lts)?(-headers)?")
RECORD_ONLY = "pack proof: pacman's record only"
MAX_LINES = 5  # of one kind, for one of Arch's packages


def manager_of(release: str) -> str:
    if release == "arch":
        return "pacman"
    return "dpkg" if release.startswith("ubuntu:") else "rpm"


def is_module(entry) -> bool:
    """A RHEL module stream's entry: its builds are hidden until the stream
    is enabled, which this proof doesn't do yet."""
    return "module" in (entry.versions or "") or "module" in (entry.fixed or "")


@dataclass(frozen=True)
class Group:
    """Packages a release's entries name together (entries sharing a name
    are one group): proved together, judged apart from the pack's others."""

    release: str
    names: tuple[str, ...]
    has_fix: bool
    module: bool = False
    omarchy: bool = False  # Omarchy's own builds

    @property
    def unproved(self) -> str | None:
        """Why this proof can't prove it."""
        if self.module:
            return "a module stream's entries, not proved here yet (they need the stream enabled)"
        if self.omarchy:
            return "Omarchy's own builds, not proved here (its repository keeps no older ones)"
        return None


def groups(pack, release: str) -> list[Group]:
    """The release's package groups, in the pack's order; module streams and Omarchy's
    own builds last."""
    found: list[tuple[list[str], bool]] = []
    modules: dict[tuple[str, ...], bool] = {}
    omarchy: dict[tuple[str, ...], bool] = {}
    for entry in pack.exposure.packages:
        if entry.release != release:
            continue
        if entry.omarchy:
            key = tuple(entry.binary_names)
            omarchy[key] = omarchy.get(key, False) or entry.fixed is not None
            continue
        if is_module(entry):
            key = tuple(entry.binary_names)
            modules[key] = modules.get(key, False) or entry.fixed is not None
            continue
        names, fix = list(entry.binary_names), entry.fixed is not None
        touching = [i for i, (n, _) in enumerate(found) if set(n) & set(names)]
        if not touching:
            found.append((names, fix))
            continue
        merged: list[str] = []
        for i in touching:
            merged += [n for n in found[i][0] if n not in merged]
            fix = fix or found[i][1]
        merged += [n for n in names if n not in merged]
        found[touching[0]] = (merged, fix)
        found = [g for i, g in enumerate(found) if i not in touching[1:]]
    return (
        [Group(release, tuple(n), f) for n, f in found]
        + [Group(release, n, f, module=True) for n, f in modules.items()]
        + [Group(release, n, f, omarchy=True) for n, f in omarchy.items()]
    )


def only(pack, group: Group):
    """The pack with only this group's entries: the host's verdict then
    reads this group alone, whatever else the server has installed."""
    keep = [
        e
        for e in pack.exposure.packages
        if e.release == group.release
        and e.omarchy == group.omarchy
        and set(e.binary_names) & set(group.names)
    ]
    return pack.model_copy(update={"exposure": pack.exposure.model_copy(update={"packages": keep})})


def releases(pack) -> list[str]:
    return list(dict.fromkeys(e.release for e in pack.exposure.packages))


def plan(pack, alma: bool = False) -> tuple[dict[str, str], list[str]]:
    """(release → image) for the releases that have one, and those that don't."""
    images = IMAGES | (ALMA if alma else {})
    have = {r: images[r] for r in releases(pack) if r in images}
    return have, [r for r in releases(pack) if r not in images]


def parse_madison(text: str) -> dict[str, list[str]]:
    """`apt-cache madison` lines (" name | version | source"), binaries only."""
    found: dict[str, list[str]] = {}
    for line in text.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) != 3 or not parts[0] or not parts[1] or parts[2].endswith("Sources"):
            continue
        versions = found.setdefault(parts[0], [])
        if parts[1] not in versions:
            versions.append(parts[1])
    return found


def parse_repoquery(text: str) -> dict[str, list[str]]:
    """`dnf repoquery --qf '%{name} %{epoch}:%{version}-%{release}'` lines,
    the epoch dropped when it is 0 (as the collector writes versions)."""
    found: dict[str, list[str]] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 2 or ":" not in parts[1]:
            continue
        name, evr = parts
        if evr.startswith("0:") or evr.startswith("(none):"):
            evr = evr.partition(":")[2]
        versions = found.setdefault(name, [])
        if evr not in versions:
            versions.append(evr)
    return found


def parse_archive(text: str) -> dict[tuple[str, str], str]:
    """(name, version) -> address, from the index pages of Arch's package archive."""
    found = {}
    for link in ARCHIVED.findall(text):
        file = urllib.parse.unquote(link)
        match = ARCH_FILE.fullmatch(file)
        if match and "/" not in file:
            found[match[1], match[2]] = f"{ARCHIVE}{file[0].lower()}/{match[1]}/{file}"
    return found


def _few(lines: list[str]) -> list[str]:
    """The last of these (oldest first), with how many came before."""
    if len(lines) <= MAX_LINES:
        return lines
    return [f"{len(lines) - MAX_LINES} more like the next, older", *lines[-MAX_LINES:]]


@dataclass
class Choice:
    vulnerable: str | None = None  # the newest build the pack calls vulnerable
    fixed: str | None = None  # the oldest build it calls fixed
    uncovered: list[str] = field(default_factory=list)  # offered builds no pattern matches
    unjudged: list[str] = field(default_factory=list)  # offered builds that read can't judge
    looks: list[str] = field(default_factory=list)  # the fix boundary, as far as it can be seen


def _sorted(manager: str, versions: list[str]) -> list[str]:
    """Oldest first, by the checker's own ordering; one it can't read is
    left out (`choose` lists it: it reads can't judge)."""
    readable = []
    for v in versions:
        try:
            compare(manager, v, v)
        except VersionError:
            continue
        readable.append(v)
    return sorted(readable, key=functools.cmp_to_key(lambda a, b: compare(manager, a, b)))


def choose(pack, group: Group, offered: dict[str, list[str]]) -> Choice:
    """Which builds to install, from what the archive offers. The group's
    first name the archive has decides the version; every name it offers is
    judged, and one no pattern matches, or that reads can't judge, is listed.
    The builds are picked by the pack's own reading, so a fix set one build
    off would still pass: what can be seen of that is listed for a look."""
    manager = manager_of(group.release)
    covering = [e for e in pack.exposure.packages if e.release == group.release]
    entries = Entries(covering, Origins())
    other = pack.exposure.other_builds
    choice = Choice()
    for name in group.names:
        uncovered, unjudged = [], []
        for version in offered.get(name, []):
            state = _state(name, version, entries, manager, other)
            if state == "absent":
                uncovered.append(
                    f"{name} {version} is offered, no pattern matches it, and the pack reads"
                    " that as not affected (other_builds): check it isn't affected"
                )
            elif state not in (VULNERABLE, FIXED):
                unjudged.append(f"{name} {version} is offered and reads {state}")
        few = _few if manager == "pacman" else list  # its archive goes back years, in order
        choice.uncovered += few(uncovered)
        choice.unjudged += few(unjudged)
    lead = next((n for n in group.names if offered.get(n)), None)
    if lead is None:
        return choice
    states = {v: _state(lead, v, entries, manager, other) for v in offered[lead]}
    ordered = _sorted(manager, offered[lead])
    vulnerable = [v for v in ordered if states[v] == VULNERABLE]
    fixed = [v for v in ordered if states[v] == FIXED]
    choice.vulnerable = vulnerable[-1] if vulnerable else None
    choice.fixed = fixed[0] if fixed else None
    fixes = dict.fromkeys(e.fixed for e in covering if lead in e.binary_names and e.fixed)
    for fix in fixes:
        if fix not in offered[lead]:
            choice.looks.append(f"the pack's fix {fix} for {lead} isn't offered by the archive")
    if choice.vulnerable and choice.fixed:
        gap = ordered.index(choice.fixed) - ordered.index(choice.vulnerable)
        if gap < 0:
            choice.looks.append(
                f"{lead} {choice.vulnerable} reads vulnerable, above {choice.fixed} (fixed)"
            )
        elif gap > 1:
            choice.looks.append(
                f"{lead} builds between {choice.vulnerable} and {choice.fixed} read neither"
            )
    return choice


def install(release: str, names: list[str], version: str) -> str:
    """The shell that installs these packages at this version (a downgrade
    when something newer is in). Nothing is removed to make room: a
    conflict fails the group rather than take out what the scan needs."""
    if manager_of(release) == "dpkg":
        wanted = " ".join(shlex.quote(f"{n}={version}") for n in names)
        return QUIET_APT + f"$APT install --no-remove --allow-downgrades {wanted}\n"
    wanted = " ".join(shlex.quote(f"{n}-{version}") for n in names)
    return QUIET_DNF + f"$DNF install {wanted}\n"


def arch_record(addresses: list[str]) -> str:
    """The shell that has pacman record these builds as installed and touch no file."""
    wanted = " ".join(shlex.quote(a) for a in addresses)
    return f"pacman -U --noconfirm --dbonly -dd {wanted}"


def record_only(names: tuple[str, ...], before: str) -> bool:
    """Whether a group's Arch builds are only recorded: one was there already (`before`, the
    installed listing), so the server may need it, or is a kernel, whose modules would
    replace the running one's."""
    there = set(before.split())
    return any(n in there or ARCH_KERNEL.fullmatch(n) for n in names)


def arch_install(names: list[str], addresses: list[str], recorded: bool) -> str:
    """The shell that installs these builds from Arch's archive, their signatures checked, or
    only records them (`recorded`: record_only, or one of the group's was already). One pacman
    refuses is recorded too, once what the group installed before it is gone: the record would
    otherwise not agree with the files left."""
    record = f"echo {shlex.quote(RECORD_ONLY)}; {arch_record(addresses)}"
    if recorded:
        return record + "\n"
    wanted = " ".join(shlex.quote(a) for a in addresses)
    quoted = " ".join(shlex.quote(n) for n in names)
    return (
        f"pacman -U --noconfirm {wanted} 2>&1 || {{\n"
        f"had=$(pacman -Qq {quoted} 2>/dev/null || true)\n"
        f'[ -z "$had" ] || pacman -R --noconfirm $had\n'
        f"{record}\n}}\n"
    )


def arch_restore(
    versions: str, now: str, names: tuple[str, ...], files: dict[tuple[str, str], str]
) -> str:
    """After a group whose builds were only recorded: the shell that puts back the record of
    those there before it, so it agrees with the files again (`pacman -Q` then and now)."""
    before, after = (dict(line.split() for line in t.splitlines()) for t in (versions, now))
    changed = [(n, before[n]) for n in names if n in before and after.get(n) != before[n]]
    if missing := [f"{n} {v}" for n, v in changed if (n, v) not in files]:
        raise RuntimeError(f"Arch's archive doesn't list the server's own {', '.join(missing)}")
    back = [files[c] for c in changed]
    return arch_record(back) + "\n" if back else "true\n"


def installed(release: str) -> str:
    """The shell that names every package dpkg or rpm holds, one a line: any state but
    gone (a failed install leaves half-installed or unpacked ones, which count). With
    pipefail, a listing that fails fails the script, never comes back empty."""
    if manager_of(release) == "dpkg":
        return (
            r"set -o pipefail; dpkg-query -W -f='${db:Status-Status} ${Package}\n'"
            """ | awk '$1 != "not-installed" && $1 != "config-files" {print $2}'\n"""
        )
    if manager_of(release) == "pacman":
        return "pacman -Qq\n"
    return r"set -o pipefail; rpm -qa --qf '%{NAME}\n'" + "\n"


def settle(release: str) -> str:
    """Before the first listing: the image's own updates stopped, a run already going
    included (systemctl stop waits for it to end), so nothing they land counts as a
    group's."""
    if manager_of(release) == "dpkg":
        return QUIET_APT + (
            "systemctl stop apt-daily.service apt-daily-upgrade.service"
            " unattended-upgrades.service || true\n"
            "$APT update -q >/dev/null\n"
        )
    if manager_of(release) == "pacman":
        return "true\n"  # Arch updates nothing by itself
    return QUIET_DNF + "systemctl stop dnf-makecache.service dnf-automatic.service || true\n"


def added(before: str, after: str) -> list[str]:
    """What a group's installs added: packages that weren't there before it."""
    was = set(before.split())
    return sorted({n for n in after.split() if n not in was})


# Never taken away, even if a group added them: a kernel (one may be running).
_KEEP = re.compile(r"(linux-(image|modules|headers)|kernel)(-|$)")


def kept(release: str, name: str) -> bool:
    """On Arch none is: a kernel a group added was only recorded."""
    return manager_of(release) != "pacman" and bool(_KEEP.match(name))


def remove(release: str, names: list[str]) -> str:
    """The shell that takes away what a group added (two .NET versions' host packages
    conflict on Ubuntu 22.04). dpkg --purge, rpm -e and pacman -R refuse rather than take a
    package something else still needs, so nothing already there goes with them."""
    quoted = " ".join(shlex.quote(n) for n in names)
    if manager_of(release) == "dpkg":
        return f"export DEBIAN_FRONTEND=noninteractive\ndpkg --purge {quoted}\n"
    if manager_of(release) == "pacman":
        return f"pacman -R --noconfirm {quoted}\n"
    return f"rpm -e {quoted}\n"


async def tidy(shell, release: str, before: str) -> list[str]:
    """After a group: take away what it added, then check nothing already there went.
    Returns what went wrong (a group's failure, not the release's); a lost connection
    still ends the release."""
    problems = []
    try:
        brought = [
            n for n in added(before, await shell(installed(release))) if not kept(release, n)
        ]
    except RuntimeError as exc:
        return [f"couldn't list what it added: {exc}"]
    if brought:
        try:
            await shell(remove(release, brought))
        except RuntimeError as exc:  # dpkg may have taken some before refusing the rest
            problems.append(f"couldn't take away all it added: {exc}")
    try:
        now = await shell(installed(release))
    except RuntimeError as exc:
        return [*problems, f"couldn't list what is left: {exc}"]
    gone = sorted(set(before.split()) - set(now.split()))
    if gone:
        # dpkg --purge and rpm -e take only what they're named: the install took these
        # (an obsoleted package, say).
        problems.append(f"something already there is gone: {', '.join(gone[:10])}")
    left = [n for n in added(before, now) if not kept(release, n)]
    if left:
        problems.append(f"left behind (the next group may meet them): {', '.join(left[:10])}")
    return problems


def listing(release: str, names: tuple[str, ...]) -> str:
    """The shell that lists every build the archive offers (repoquery lists
    every version on dnf 4 and 5 alike). For Arch, its archive's index pages: a
    package it doesn't have is left out, and a page that can't be read whole fails."""
    quoted = " ".join(shlex.quote(n) for n in names)
    if manager_of(release) == "dpkg":
        return (
            QUIET_APT
            + f'$APT update -q >/dev/null\nfor n in {quoted}; do apt-cache madison "$n"; done\n'
        )
    if manager_of(release) == "pacman":
        return "page=$(mktemp)\n" + "".join(
            f"code=$(curl -sS --retry 3 --max-time 120 -o \"$page\" -w '%{{http_code}}' {url})\n"
            'case "$code" in\n'
            "    200) tail -n 3 \"$page\" | grep -q '</html>'"
            f' || {{ echo "cut off: {url}" >&2; exit 1; }}; cat "$page" ;;\n'
            "    404) ;;\n"
            f'    *) echo "HTTP $code: {url}" >&2; exit 1 ;;\n'
            "esac\n"
            for url in (f"{ARCHIVE}{n[0].lower()}/{urllib.parse.quote(n, safe='')}/" for n in names)
        )
    qf = "%{name} %{epoch}:%{version}-%{release}\\n"
    return (
        QUIET_DNF
        + "dnf -q makecache >/dev/null\n"
        + f"dnf -q repoquery --arch x86_64,noarch --qf '{qf}' {quoted}\n"
    )


def offered_from(release: str, text: str) -> dict[str, list[str]]:
    if manager_of(release) == "pacman":
        found: dict[str, list[str]] = {}
        for name, version in parse_archive(text):
            found.setdefault(name, []).append(version)
        return {n: _sorted("pacman", v) for n, v in found.items()}
    return parse_madison(text) if manager_of(release) == "dpkg" else parse_repoquery(text)


@dataclass
class Result:
    scenario: str  # the release
    passed: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    unproved: list[str] = field(default_factory=list)  # and anything else for a look
    error: str | None = None


def facts(assessment: dict, snapshot, pack, names: tuple[str, ...], group=()) -> dict:
    """The pack's exposure as the assessment has it, and each of these
    installed packages (by name and architecture) as the pack judges it."""
    exposure = next(e for e in assessment["exposures"] if e["pack"] == pack.id)
    packages = snapshot.sections["packages"].items
    found = judge(pack, snapshot.sections["host"].items, packages, [], datetime.now(UTC))
    judged = {p.key: (p.version, p.status) for p in found.packages if p.name in names}
    rest = {
        p.key: (p.version, p.status)
        for p in found.packages
        if p.name in group and p.name not in names
    }  # the group's others on the host, left as they were: they count in the verdict
    return {"exposure": exposure, "judged": judged, "rest": rest}


def expect_stage(result: Result, stage: str, seen: dict, version: str, wanted: str) -> None:
    """Every package installed at the version, each judged `wanted`, and
    the host's exposure (to this group alone) `wanted` too."""
    judged = seen["judged"]
    summary = f"status {seen['exposure']['status']}, packages {judged}"
    if seen.get("rest"):
        summary += f", left as they were {seen['rest']}"
    print(f"{result.scenario}: {stage}: {summary}")
    claims = [
        (f"installed at {version}", bool(judged) and all(v == version for v, _ in judged.values()))
    ]
    claims += [(f"{k} reads {wanted}", s == wanted) for k, (_, s) in sorted(judged.items())]
    claims.append((f"the host reads {wanted}", seen["exposure"]["status"] == wanted))
    for claim, held in claims:
        (result.passed if held else result.failed).append(f"{stage}: {claim}")
    if not all(held for _, held in claims):
        result.failed.append(f"{stage}: saw {summary}")


async def prove(api, release: str, image: str, pack, region: str, work: Path) -> Result:
    result = Result(release)
    tag = release.replace(":", "")
    root_key = asyncssh.generate_private_key("ssh-ed25519")
    scanner_key = asyncssh.generate_private_key("ssh-ed25519")
    key_file = work / f"{tag}-scanner"
    scanner_key.write_private_key(key_file)
    label = proof.run_label(image)
    try:
        node = await proof._create_server(
            api, label, proof.IMAGES[image], region,
            root_key.export_public_key().decode().strip(),
        )  # fmt: skip
    except Exception as exc:
        result.error = f"could not create the server: {type(exc).__name__}: {exc}"
        return result
    print(f"{release}: created {label} (id {node['id']}, {image})")
    try:
        deadline = time.monotonic() + 600
        while node["status"] != "running":
            if time.monotonic() > deadline:
                raise TimeoutError("server did not start within 10 minutes")
            await asyncio.sleep(5)
            node = await asyncio.to_thread(api.get, node["id"])
        address = node["ipv4"][0]
        known = work / f"{tag}-known_hosts"
        root = Host(name=f"{tag}-root", address=address, user="root", sudo="root")
        await proof.wait_for_ssh(root, known, deadline)
        async with asyncssh.connect(
            address, username="root", client_keys=[root_key], known_hosts=str(known),
            agent_path=None, gss_host=None, config=None, keepalive_interval=30,
        ) as conn:  # fmt: skip
            controller = (await conn.run("echo $SSH_CLIENT", check=True, timeout=60)).stdout
            setup = proof.SETUP.replace("{controller}", controller.split()[0]).replace(
                "{scanner_key}", scanner_key.export_public_key().decode().strip()
            )
            await proof.set_up(conn, setup, tag)
            home = work / f"{tag}-home"
            config, _ = initialise(home)
            scanner = Host(
                name=tag, address=address, user="scanner", auth="key",
                key_path=str(key_file), sudo="nopasswd",
            )  # fmt: skip

            async def shell(script: str) -> str:
                done = await conn.run(proof.strict(script), timeout=1800)
                if done.exit_status != 0:
                    raise RuntimeError(f"on the server: {done.stderr[-600:]}")
                return done.stdout

            async def look(alone, names: tuple[str, ...], group: tuple[str, ...]) -> dict:
                await detection.collect(home, config, scanner, known)
                store = Store(database_file(home))
                try:
                    identity = load_identity(Path(config.identity_file))
                    recipients = load_config(home).recipients
                    assessment = analyze(
                        store, tag, identity, recipients, packs=[alone],
                        whitelist=proof.proof_whitelist(home, tag),
                    )  # fmt: skip
                    row = store.bundle(assessment["bundle_id"])
                    snapshot = snapshot_of(store, row, identity, recipients)
                    return facts(assessment, snapshot, alone, names, group)
                finally:
                    store.close()

            async def stage(alone, what, offered, group, version, wanted) -> None:
                names = [n for n in group.names if version in offered.get(n, [])]
                left = [n for n in group.names if offered.get(n) and n not in names]
                result.unproved += [
                    f"{what}: {n} isn't offered at {version}, left as it was" for n in left
                ]
                title = f"{what} {version}"
                if release == "arch":
                    addresses = [files[n, version] for n in names]
                    script = arch_install(names, addresses, group in recorded)
                else:
                    script = install(release, names, version)
                said = await shell(script)
                if RECORD_ONLY in said:
                    recorded.add(group)
                    title += " (pacman's record only)"
                    for line in said.partition(RECORD_ONLY)[0].splitlines()[-3:]:
                        print(f"{release}: {title}: {line}")
                seen = await look(alone, tuple(names), group.names)
                expect_stage(result, title, seen, version, wanted)

            await shell(settle(release))
            files: dict[tuple[str, str], str] = {}  # Arch's builds, by name and version
            recorded: set[Group] = set()  # Arch: groups whose builds pacman only recorded
            for group in groups(pack, release):
                what = "/".join(group.names)
                if group.unproved:
                    result.unproved.append(f"{what}: {group.unproved}")
                    continue
                try:
                    before = await shell(installed(release))
                    if not before.split():
                        raise RuntimeError("the installed packages couldn't be listed")
                except RuntimeError as exc:
                    result.failed.append(f"{what}: {exc}")
                    continue
                try:
                    alone = only(pack, group)
                    listed = await shell(listing(release, group.names))
                    offered = offered_from(release, listed)
                    if release == "arch":
                        files.update(parse_archive(listed))
                        versions = await shell("pacman -Q\n")
                        if record_only(group.names, before):
                            recorded.add(group)
                    for name in group.names:
                        shown = offered.get(name, [])
                        if release == "arch" and len(shown) > 20:  # the archive goes back years
                            shown = [f"{len(shown) - 20} older", *shown[-20:]]
                        builds = ", ".join(shown) or "none"
                        print(f"{release}: offered {name}: {builds}")
                    choice = choose(alone, group, offered)
                    result.unproved += [f"{what}: {line}" for line in choice.uncovered]
                    result.unproved += [f"{what}: {line}" for line in choice.unjudged]
                    result.unproved += [f"{what}: {line}" for line in choice.looks]
                    if not any(offered.get(n) for n in group.names):
                        result.unproved.append(f"{what}: the archive offers none of them")
                        continue
                    if choice.vulnerable is None:
                        result.unproved.append(
                            f"{what}: no build the pack calls vulnerable is offered"
                        )
                    else:
                        await stage(alone, what, offered, group, choice.vulnerable, VULNERABLE)
                    if choice.fixed is None:
                        why = (
                            "no offered build reads fixed: the fix isn't published yet,"
                            " or the pack's fix is set too high"
                            if group.has_fix
                            else "the pack has no fix"
                        )
                        result.unproved.append(f"{what}: fixed not proved ({why})")
                    else:
                        await stage(alone, what, offered, group, choice.fixed, FIXED)
                except (asyncssh.Error, OSError):
                    raise  # the connection or a timeout: the release ends here
                except Exception as exc:  # this group only: the next is judged apart
                    result.failed.append(f"{what}: {type(exc).__name__}: {exc}")
                if group in recorded:
                    try:
                        now = await shell("pacman -Q\n")
                        await shell(arch_restore(versions, now, group.names, files))
                    except RuntimeError as exc:
                        result.failed.append(f"{what}: its record wasn't put back: {exc}")
                # What this group added goes, so the next doesn't meet it (one already
                # there stays, at the version the group left).
                result.failed += [f"{what}: {p}" for p in await tidy(shell, release, before)]
    except Exception as exc:
        result.error = f"{type(exc).__name__}: {exc}"
    finally:
        try:
            await asyncio.to_thread(api.delete, node["id"])
            print(f"{release}: deleted {label}")
        except Exception as exc:  # the end-of-run sweep tries again
            print(f"{release}: could not delete {label}: {exc}")
    return result


def verdict(r: Result) -> str:
    if r.error or r.failed:
        return "FAIL"
    return "NEEDS A LOOK" if r.unproved or not r.passed else "PASS"


def report(results: list[Result]) -> int:
    print()
    for r in results:
        print(f"=== {r.scenario}: {verdict(r)}")
        if r.error:
            print(f"  error: {r.error}")
        for line in r.passed:
            print(f"  ok        {line}")
        for line in r.failed:
            print(f"  FAILED    {line}")
        for line in r.unproved:
            print(f"  look      {line}")
    verdicts = {verdict(r) for r in results}
    return 1 if "FAIL" in verdicts else 2 if verdicts - {"PASS"} else 0


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--pack", type=Path, required=True)
    parser.add_argument(
        "--release", nargs="+", help="only these releases (as the pack writes them)"
    )
    parser.add_argument("--alma", action="store_true", help="prove RHEL on AlmaLinux, not Rocky")
    parser.add_argument("--region", default="us-sea")
    parser.add_argument(
        "--go", action="store_true", help="create the servers (each run needs an OK)"
    )
    args = parser.parse_args()
    pack = read(args.pack.read_bytes())
    have, missing = plan(pack, args.alma)
    # A server would prove nothing: said, and none is made.
    idle = [r for r in have if all(g.unproved for g in groups(pack, r))]
    if args.release:
        unknown = set(args.release) - set(have) - set(missing)
        if unknown:
            parser.error(f"not releases the pack names: {', '.join(sorted(unknown))}")
        have = {r: i for r, i in have.items() if r in args.release}
        missing = [r for r in missing if r in args.release]
    print(f"{pack.id} version {pack.version}:")
    for release, image in have.items():
        names = "; ".join(
            "/".join(g.names)
            + (" (a module stream: not proved)" if g.module else "")
            + (" (Omarchy's own builds: not proved)" if g.omarchy else "")
            for g in groups(pack, release)
        )
        print(f"  {release} on {image}: {names}")
    for release in missing:
        print(f"  {release}: no image, can't be proved here")
    skipped = [Result(r, unproved=["no image for this release"]) for r in missing] + [
        Result(r, unproved=[f"{'/'.join(g.names)}: {g.unproved}" for g in groups(pack, r)])
        for r in have
        if r in idle
    ]
    have = {r: i for r, i in have.items() if r not in idle}
    print(f"{len(have)} servers, about {len(have) * CENTS_PER_SERVER}¢")
    if not args.go:
        print("Nothing created: add --go to run it.")
        return 0
    if not have:
        return report(skipped)
    proof._cancel_on_sigterm()
    api = proof.Linode(proof.linode_token())
    await asyncio.to_thread(proof.sweep, api)
    try:
        with tempfile.TemporaryDirectory(prefix="cc-pack-proof-") as work:
            results = await asyncio.gather(
                *(prove(api, r, i, pack, args.region, Path(work)) for r, i in have.items())
            )
    finally:
        await asyncio.to_thread(proof.sweep_run, api)
    left = [n["label"] for n in await asyncio.to_thread(api.tagged)
            if n["label"].startswith(f"{proof.LABEL_PREFIX}{proof.RUN}-")]  # fmt: skip
    if left:
        print(f"SERVERS LEFT RUNNING, delete them by hand: {', '.join(left)}")
    results += skipped
    status = report(results)
    return 1 if left else status


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    raise SystemExit(asyncio.run(main()))
