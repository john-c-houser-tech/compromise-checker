"""Checks (DESIGN.md §8): small rules over a bundle's events and snapshot,
and its changes since the host's baseline, each producing findings.

A finding says what was seen, how much it matters (a band, and the
likelihood ratio scoring gives it, checker/scoring.py), whether it is a sign of compromise,
of poor hygiene or of exposure (principle 9), what it involves, and which
events, snapshot items and changes show it."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

from checker.events import Event
from checker.snapshot import Snapshot

# 2: the critical band, variants; 3: more variants; 4: exe entities and
# entities_complete; 5: sudo.rules name the account or group; 6: account
# and key variants; 7: network checks (8.8); 8: anti-forensics (8.10); 9:
# software changes (8.11); 10: outgoing mail (8.9); 11: web applications (8.12);
# 12: containers (8.13); 13: logins at unusual hours (Phase 3, decision 4);
# 14: threat packs' detections (plan 4.5); 15: nftables read as JSON beside text; 16: no
# folder name from the server in a title (it's in the summary); 17: account changes the
# baseline's own logs held, containerd's new random port, and dpkg lists rewritten by their
# own package's update are no longer counted (#198-#200); 18: changed PAM modules judged
# against the distribution's own packages (#189); 19: an unchanged PAM module whose owner
# changed is held to the baseline's owner and reported (#217); 20: a PAM module no package
# lists in a complete owner list, or only under malformed names; an owner list cut at its
# limit, or left incomplete; a module whose package isn't installed or signed; 21: a PAM
# module of any name with no owner, a file in a PAM module directory with no hash; 22: a PAM
# line naming a module outside the module directories, a module directory leading elsewhere;
# 23: a /etc/pam.d link added, leading elsewhere, or removed (service_link); 24: /etc/pam.d, or a
# file in it, the collector wouldn't follow (unexamined); 25: an empty firewall chain or table
# that accepts all is low (empty_chain); 26: resolv.conf rewritten with the same settings, no
# change; 27: a new home's start-up files copied from /etc/skel are one low finding
# (skel_copy); 28: home files the baseline's collector didn't look for aren't new; 29: homes'
# bin folders (home_bin, home_bin_shadow); 30: a new PAM file of only the system's own stacks is
# one medium (include_only); 31: PAM's vendor folders (/usr/lib/pam.d), a folder first looked
# in named, not added (first_look); 32: a file's mode only, put back to its package's own taking
# permissions away, is its package's update (mode_put_back); 33: fail2ban's nftables table
# missing after a reboot, before its first ban, is informational (f2b_after_reboot); 34: a rule
# in fail2ban's chain that fail2ban doesn't write (net.f2b_chain_rule); f2b_after_reboot counts
# fail2ban's chains' settings and its nftables rule as its table's own; 35: variants for
# account.password (by event), process.executable (by kind) and persistence.changes' added and
# changed files (by section, the loader's files and at jobs apart), kernel.taint's flags without
# a module, files.privileged's device nodes, files.web by reason, package.changed by what
# differs, sshd.config by what a setting governs, and persistence.homes' units, autostart entries
# and lingering users, so each can carry its own ATT&CK techniques. 36: findings carry them
# (`attack`), so an assessment from before has to be analysed again to show them. 37: ports that
# answer the outside port scan with no listener on the server (net.hidden_listener). 38: Arch:
# pacman's lists explained by their own update, keyring updates, pacman's repository files read,
# .pacnew leftovers, and the system-and-packages-disagree gap (the Arch and Omarchy plan, A.3).
# 39: pacman's repository order and signature levels (software.repository's above, order and
# signatures). 40: packages built on the machine or installed from a file (software.packages'
# foreign and replaced, and the coverage's foreign_packages; the Arch and Omarchy plan, A.5a).
# 41: on Omarchy, those under a name Omarchy's repository has (omarchy_name, A.5b).
# 42: a desktop's start-up places (Hyprland's configuration and where Omarchy's Lua loads from,
# the session's environment, display managers' sessions and settings), judged new only once a
# collector reads them (A.5c).
# 43: Arch's web account (http) is a web account for the network checks, and Arch's PHP
# set-up (/etc/php itself) is judged for a pack's mitigations (A.6).
# 44: a pacman package file's mode or owner its package declares (tmpfiles.d, Postfix's
# postfix-files, nginx's temporary folders) isn't a change (A.6).
# 45: set-group-ID that Arch's postfix declares in its own tmpfiles line, when Postfix's table
# says the same with a group (A.6's detection proof).
# 46: a pam_exec line in its package's own PAM file, the same as in the signed package, is
# information (Omarchy's login files run programs; John, 2026-12-18).
# 47: code in /dev/zero shared memory in the system's PHP-FPM is information when its own
# settings make the JIT buffer and FFI is closed to scripts (first-check false alarms, step 1).
# 48: the account this tool signs in as, created before the host's first collection, is
# information (step 3).
# 49: a backdated script in a Composer package, in an application with vendor/autoload.php, is
# information (step 4).
# 50: a large archive in a scratch place names its owner and when it was written, for the
# data-leaving chain (first-check scoring plan, decision 4).
# 51: a Composer package's script is timed against Composer's record of its packages too
# 52: a new log file that was given a deleted one's inode number isn't a truncated log
# 53: one rule for whether two collections' logs are the same file, in logs.cleared and
# net.config; a rotated copy holds the old log only when it's no smaller
# 54: a web shell's command is read up to the shell's own punctuation, and after `sh -c --`
# 55: and past what only leads up to it: a subshell, a variable set for it, `env`, `exec`
# 56: Arch and Omarchy are judged by a threat pack's `arch` entries, each build by the entry
# for its own repository
# 57: a finding on many events cites the most serious first, and counts the ones it leaves out
# 58: a package file only the group root may now write, with only root in that group, is low
# (Linode's Arch image; John, 2026-12-26).
# 59: repository files the distribution's own signed package explains as an update are one low
# finding (John, 2026-12-26), and a network file whose dates alone changed is no change
# 60: a package's folder with the mode its own service gives it is no change (Alma 10's fwupd;
# John, 2026-12-26)
# 61: an audit log that ends before the server's first start, as AlmaLinux's cloud images
# have, is low (John, 2026-12-27)
# 62: after an Ubuntu release upgrade, a pack judges each earlier version by the release it was
# installed on, and a fixed package removed and put back keeps its fix's date (John, 2026-12-29)
# 63: files in places of systemd's a baseline's collector didn't read aren't new, nor what its
# links lead to; what each start applies (tmpfiles.d and the like) is judged
# (plans/systemd-folders-2026-12-26.md)
# 64: a process with something mounted over its folder in /proc is hidden (John, 2026-12-30)
# 65: a package left from the Ubuntu release before, which its entries call vulnerable and those
# for the release now don't name, can't be judged; it read as not affected (issue #554)
# 66: packages that rpm dates before a baseline whose collector couldn't read rpm's log are said
# apart from those installed since (low, as before)
# 67: a start-up or systemd file under /run (or a link to one), in a place the baseline's collector
# didn't read, no longer says that it changed after the baseline
# 68: systemd's own link of /etc/xdg/systemd/user to /etc/systemd/user, which every baseline's
# collector read, isn't a new file when an update made it again, and Ubuntu's of modules.conf to
# /etc/modules is as old as that file, also with no result of package checking
# 69: a PAM link that an update's signed package added counts into that update's finding (John,
# 2026-12-31)
# 70: on the RHEL family a package's fix keeps its date through an upgrade from 9 to 10, and one
# fixed and then removed, or gone with no line in dnf's history, counts until then (#553)
# 71: a package whose first change in the package history replaced a fixed version was fixed by the
# history's start, at the latest, unless it lacks lines; not at that change, exactly (#555)
# 72: a mount over the system's folders or the kernel's lists is a finding (files.covered), and
# makes only findings about files under it count for half, if it is a high finding
# (John, 2026-12-31). Also units in memory for signed-in accounts (persistence.changes and
# .homes), folders systemd was told to load services from (persistence.unit_folders) and start-up
# programs that no package owns (persistence.start_programs; John, 2027-01-01). Also lines of
# sudoers, sshd's configuration and PAM's files in another order, and PAM files that others than
# root can write (John, 2026-12-31); lines gone from the package history since an earlier check
# (logs.cleared), which are put back to work out the exposure (John, 2027-01-01)
CHECKS_VERSION = 72

COMPROMISE = "compromise indicator"
HYGIENE = "hygiene"
EXPOSURE = "exposure"
CATEGORIES = (COMPROMISE, EXPOSURE, HYGIENE)
# critical: the strongest signs (DESIGN.md §11.1's critical examples);
# high: DESIGN.md §8's ★ checks. The likelihood ratio behind each band is
# in checker/scoring.py.
BANDS = ("critical", "high", "medium", "low", "info")


@dataclass
class Finding:
    check: str  # the check's id, e.g. "account.uid0"
    title: str
    category: str
    band: str
    summary: str  # one line: what, who, where
    entities: list[str] = field(default_factory=list)  # "account:eve", "address:203.0.113.9"
    # What shows it: {"event": index}, {"item": [section, key]},
    # {"change": [against, section, key, how]} or {"live": ["processes", pid]}.
    evidence: list[dict[str, Any]] = field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None
    new: bool = False  # changed since the previous bundle, not only since the baseline
    uncertain: str | None = None  # why it may be wrong (a section not fully collected)
    # Which of a check's kinds of finding this is, where they differ in
    # weight (scoring's overrides, whitelists).
    variant: str | None = None
    # False when `entities` lists only some of what the finding is about (a
    # group of many files): a whitelist rule naming an entity can't vouch
    # for the ones not listed, so it doesn't match.
    entities_complete: bool = True
    # A threat pack's weight for it (checker/packs/detect.py): its own
    # detection's ratio, or a core finding's raised while the host was
    # exposed, with the pack that raised it.
    likelihood_ratio: float | None = None
    raised_by_pack: str | None = None
    # A threat pack's ATT&CK techniques for it (its own detection's, or its threat's for an
    # exposure), which `attack` is made from once the band is final (checker/attack.py).
    pack_attack: list[str] | None = None
    # How many more logged events it rests on than `evidence` cites (checker/checks/citing.py).
    uncited: int = 0

    def as_dict(self) -> dict[str, Any]:
        found = asdict(self)
        if found["pack_attack"] is None:
            del found["pack_attack"]  # the core checks' findings, as before
        return found


@dataclass
class Context:
    """What a check reads."""

    host: str
    bundle_id: str
    events: list[Event]
    snapshot: Snapshot
    baseline_id: str | None = None
    since_baseline: dict[str, dict[str, Any]] | None = None  # None: nothing to compare with
    since_previous: dict[str, dict[str, Any]] | None = None
    # Earlier bundles' events, oldest first, loaded only if a check asks.
    earlier_events: Callable[[], list[list[Event]]] = lambda: []
    # When each of those was collected (controller clock), in the same order.
    earlier_times: Callable[[], list[str]] = lambda: []
    # The same bundles, for the package history (checker/package_log.py).
    earlier_checks: Callable[[], list[Any]] = lambda: []
    # The baseline bundle's own events, loaded only if a check asks (none without one).
    baseline_events: Callable[[], list[Event]] = lambda: []
    scanner: str | None = None  # the account the tool logs in as
    # Whether that account was made for this tool by its setup (the host's
    # account setting, as its session recorded it), not one that was there.
    scanner_new: bool = False
    # When the previous bundle was collected (controller clock): an event
    # before it was in that bundle's analysis already.
    previous_time: str | None = None
    # Why change-based checks can't run, when they can't.
    no_baseline: str = "no baseline yet"
    # The previous bundle's snapshot, for what only its live part shows (a
    # log that shrank since then).
    previous_snapshot: Snapshot | None = None
    # When the baseline was collected (controller clock), and its snapshot:
    # what logs show after it is judged against what they showed before
    # (mail volume), and its live part against this one's (queue size).
    baseline_time: str | None = None
    baseline_snapshot: Snapshot | None = None
    # What a check couldn't judge, for the assessment's coverage (checks add
    # to it as they run).
    gaps: list[str] = field(default_factory=list)
    # Threat packs in force (checker.packs.format.Pack), when the bundle was
    # collected (controller clock), and each pack's exposure judged once
    # (checker.packs.exposure), for the pack check and the prior.
    packs: list[Any] = field(default_factory=list)
    collected_at: str | None = None
    exposures: list[Any] = field(default_factory=list)
    pack_origins: Any = None  # whose builds pacman's packages are (checker.packs.exposure.Origins)
    # PAM modules (every one since V.7) checked against the distribution's own
    # packages (checker.official): {"files": {path: result}, ...}, or None when that
    # wasn't done for this collection (turned off, or not run).
    official: dict[str, Any] | None = None
    # The outside port scan's record (checker.outside), kept with the session: None when the
    # scan is off for this server, or the collection is older than the scan.
    outside: dict[str, Any] | None = None

    def of(self, *types: str) -> Iterator[tuple[int, Event]]:
        """(index, event) for events of these types (or type prefixes ending
        in "."), the tool's own session left out."""
        for index, event in enumerate(self.events):
            if event.own_session:
                continue
            if any(
                event.type == t or (t.endswith(".") and event.type.startswith(t)) for t in types
            ):
                yield index, event

    def items(self, section: str) -> dict[str, dict[str, Any]]:
        found = self.snapshot.sections.get(section)
        return found.items if found else {}

    def changes(self, section: str) -> dict[str, Any] | None:
        """The section's changes since the baseline (added, removed,
        changed, comparable, notes); None when there is no baseline to
        compare with yet, an empty change when nothing changed."""
        if self.since_baseline is None:
            return None
        return self.since_baseline.get(
            section, {"added": {}, "removed": {}, "changed": {}, "comparable": True, "notes": []}
        )

    def new_since_previous(self, section: str, key: str) -> bool:
        if self.since_previous is None:
            return True
        diff = self.since_previous.get(section) or {}
        if key.startswith("nft-json: ") and diff.get("nft_json"):
            return True  # one of the two had no JSON: can't say it isn't new
        if not diff.get("comparable", True) and not any(
            diff.get(kind) for kind in ("added", "removed", "changed")
        ):
            return True  # the previous bundle didn't collect it: can't say it isn't new
        return any(key in diff.get(kind, {}) for kind in ("added", "removed", "changed"))

    def change_ref(self, section: str, key: str, how: str) -> dict[str, Any]:
        return {"change": [self.baseline_id, section, key, how]}

    def uncertain(self, section: str) -> str | None:
        """Why a change-based finding in a section may be wrong."""
        diff = self.changes(section)
        if diff and not diff["comparable"]:
            return "; ".join(diff["notes"])
        current = self.snapshot.sections.get(section)
        if current is not None and not current.complete:
            return "not fully collected: " + "; ".join(current.gaps[:3])
        return None


def span(events: list[Event]) -> tuple[str | None, str | None]:
    times = sorted(e.corrected for e in events if e.corrected)
    return (times[0], times[-1]) if times else (None, None)


@dataclass
class Check:
    id: str
    title: str
    needs_baseline: bool
    run: Callable[[Context], list[Finding]]
    # The kinds of finding it reports, where they weigh differently or a
    # whitelist rule may want one only (Finding.variant).
    variants: tuple[str, ...] = ()


REGISTRY: list[Check] = []


def check(id: str, title: str, *, needs_baseline: bool = False, variants: tuple[str, ...] = ()):
    """Register a check: a function from a Context to findings."""

    def register(run: Callable[[Context], list[Finding]]):
        REGISTRY.append(Check(id, title, needs_baseline, run, variants))
        return run

    return register


def load_checks() -> dict[str, Check]:
    """Every check, by id (importing the modules registers them)."""
    from checker.checks import (  # noqa: F401 - they register
        accounts,
        antiforensics,
        containers,
        files,
        integrity,
        kernel,
        mail,
        mounts,
        network,
        packs,
        persistence,
        processes,
        reboots,
        software,
        start_programs,
        web,
    )

    return {c.id: c for c in REGISTRY}


def run_checks(context: Context) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Every check's findings, most serious first, and a line per check:
    whether it ran, was skipped (no baseline yet) or failed."""
    load_checks()
    from checker.checks.mounts import doubt_under_mounts  # it imports this module

    findings: list[Finding] = []
    ran: list[dict[str, Any]] = []
    # By id: the registry's order is whatever order the modules happened to
    # be imported in, and the list of what ran must not depend on that.
    for item in sorted(REGISTRY, key=lambda c: c.id):
        if item.needs_baseline and context.since_baseline is None:
            ran.append({"check": item.id, "status": context.no_baseline})
            continue
        try:
            found = item.run(context)
        except Exception as exc:  # one broken check must not hide the others
            ran.append({"check": item.id, "status": f"failed: {type(exc).__name__}: {exc}"})
            continue
        ran.append({"check": item.id, "status": "ran", "findings": len(found)})
        findings += found
    doubt_under_mounts(context, findings)
    previous = parse_time(context.previous_time)
    for finding in findings:
        # A finding from the logs alone is new when its latest event came
        # after the previous bundle was collected.
        if any("change" in ref for ref in finding.evidence):
            continue
        if any("event" in ref for ref in finding.evidence):
            last = parse_time(finding.last_seen)
            finding.new = previous is None or last is None or last > previous
    order = {band: i for i, band in enumerate(BANDS)}
    findings.sort(key=lambda f: (order[f.band], CATEGORIES.index(f.category), f.check, f.summary))
    return findings, ran


def parse_time(text: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(text) if text else None
    except ValueError:
        return None
