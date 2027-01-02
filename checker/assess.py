"""Analysing a host's bundle (DESIGN.md §6): the checks over its events, its
snapshot and its changes since the baseline, with what the collection could
not see (principle 8), stored as an encrypted assessment."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
from datetime import UTC, date, datetime
from functools import partial
from pathlib import Path
from typing import Any

import pyrage
from pyrage import x25519

from checker import attack, family, package_log, record_shapes
from checker.analysis import (
    load_events,
    load_official,
    parse_bundle,
    snapshot_of,
    store_official,
    store_parsed,
)
from checker.baseline import changes, usable_bundles
from checker.checks import CHECKS_VERSION, Context, parse_time, run_checks
from checker.checks.containers import uninventoried
from checker.checks.mounts import notes as mount_notes
from checker.correlate import find_chains
from checker.events import PARSER_VERSION, Event
from checker.evidence import Config, EvidenceError, Store, open_text, seal_text
from checker.inventory import Inventory
from checker.official import (
    authselect_targets,
    config_targets,
    omarchy_machine,
    pack_names,
    pack_origins,
    stored_is_current,
    verify_pam,
    wants_omarchy_names,
)
from checker.official import summary as official_counts
from checker.official import targets as official_targets
from checker.packs.detect import raise_referenced
from checker.scoring import DEFAULT_PRIOR, SCORING_VERSION, score
from checker.snapshot import FULL, SNAPSHOT_VERSION, WTMPDB, Snapshot, compare
from checker.whitelist import Whitelist

# Logs whose reach (how far back they go) the coverage reports.
LOG_SOURCES = ("auth_log", "auth_journal", "system_journal", "login_records")
# Event sources whose reach is reported too, though no module has their name.
REACH_ONLY = ("mail_log", "mail_journal")
LARGE_CLOCK_OFFSET = 120  # seconds
# 2: scored (prior, each finding's ratio and contribution, the score).
ASSESSMENT_FORMAT = 2


def prior_for(host: str, config: Config, inventory: Inventory) -> tuple[float, str]:
    """The prior a host's score starts from, and where it comes from: the
    host's own in the inventory, its group's, or the configuration's."""
    entry = next((h for h in inventory.hosts if h.name == host), None)
    if entry is not None and entry.prior is not None:
        return entry.prior, "host"
    if entry is not None and entry.group in config.group_priors:
        return config.group_priors[entry.group], f"group {entry.group}"
    return config.prior, "configuration"


def events_of(store: Store, row: Any, identity, recipients: list[str]) -> list[Event]:
    parsed = load_events(store, row, identity)
    if parsed is None:
        parsed = parse_bundle(row, identity)
        store_parsed(store, row, recipients, parsed)
    return parsed.events


def coverage(
    row: Any, identity, events: list[Event], events_summary: dict, snapshot: Snapshot
) -> dict[str, Any]:
    """What this collection could not see, or saw only in part."""
    summary = json.loads(open_text(row["summary"], identity) or "{}")
    manifest = summary.get("manifest") or {}
    trailer = summary.get("trailer") or {}
    planned = set(manifest.get("modules_planned") or [])
    gaps: list[str] = []
    gaps += system_gaps(snapshot)
    if row["status"] != "complete":
        gaps.append(f"the bundle is {row['status']}")
    missing = sorted((FULL | set(LOG_SOURCES) | {"boots"}) - planned) if planned else []
    if missing:
        gaps.append("not collected: " + ", ".join(missing))
    for module, result in sorted((trailer.get("modules") or {}).items()):
        if result.get("status") != "ok":
            gaps.append(f"module {module}: {result.get('status')}")
    for source in summary.get("sources") or []:
        if source.get("truncated"):
            gaps.append(
                f"{source.get('module')} {source.get('name')}: cut short"
                f" ({source.get('truncated_reason') or 'truncated'})"
            )
    for error in (summary.get("errors") or [])[:20]:
        gaps.append(f"error in {error.get('module')}: {error.get('message')}")
    for name, section in snapshot.sections.items():
        if not section.complete:
            gaps.append(f"{name} incomplete: " + "; ".join(section.gaps[:3]))
    reach = {}
    for prefix in LOG_SOURCES + REACH_ONLY:
        times = sorted(
            e.corrected
            for e in events
            if e.corrected and (e.source == prefix or e.source.startswith(prefix + ":"))
        )
        if times:
            first, last = datetime.fromisoformat(times[0]), datetime.fromisoformat(times[-1])
            reach[prefix] = {
                "from": times[0],
                "to": times[-1],
                "days": round((last - first).total_seconds() / 86400, 1),
            }
    if not any(p in reach for p in ("auth_log", "auth_journal")):
        gaps.append("no authentication log events: logins and sudo can't be checked")
    if "system_journal" not in reach:
        gaps.append("no system journal events: kernel messages and shutdowns can't be checked")
    if not any(e.type in ("system.boot_journal", "system.boot") for e in events):
        gaps.append("no boot list or boot records: reboots can't be classified")
    if snapshot.live.get("login_database_unread"):
        gaps.append(
            f"login database not read ({WTMPDB}): logins and boots kept only there aren't seen"
        )
    gaps += mount_notes(snapshot)
    gaps += web_gaps(snapshot)
    others = (snapshot.live.get("containers_summary") or {}).get("not_inventoried") or []
    if others:
        gaps.append("containers not inventoried: " + ", ".join(others))
    missing = uninventoried(snapshot)
    if missing:
        gaps.append(
            f"{missing} running container{'s' if missing != 1 else ''} (by their processes'"
            " cgroups) that no runtime state file described: a layout not recognised"
        )
    withheld = snapshot.live.get("mail_logs_withheld")
    if withheld:
        gaps.append(f"mail logs not collected ({withheld.get('reason')}): outgoing mail unchecked")
    offset = events_summary.get("clock_offset_seconds")
    if offset is not None and abs(offset) > LARGE_CLOCK_OFFSET:
        gaps.append(f"the host's clock is {offset:+.0f} s off the controller's")
    # What the collection held that wasn't read (GHSA-96cr-658g-hm2c).
    for problem in (events_summary.get("record_problems") or [])[:20]:
        gaps.append(f"logins and logs: {problem}")
    if events_summary.get("record_problems_more"):
        more = events_summary["record_problems_more"]
        gaps.append(f"logins and logs: {more} more that couldn't be read")
    for note in (snapshot.live.get("set_aside") or [])[:20]:
        gaps.append(f"set aside: {note}")
    more = snapshot.live.get("set_aside_more") or {}
    if more:
        counted = ", ".join(f"{module} {count}" for module, count in sorted(more.items())[:30])
        gaps.append(f"set aside, more than listed: {counted}")
    if events_summary.get("time_zone_assumed"):
        gaps.append("the host's time zone is unknown: UTC assumed for syslog dates")
    if events_summary.get("own_login_found") is False:
        gaps.append(
            "this tool's own SSH login was not recognised, by its port or its key (NAT, and"
            " not one login with its key?): it and what followed from it are listed as findings"
        )
    covered = {"gaps": gaps, "log_reach": reach}
    foreign = family.foreign_packages(snapshot)
    if foreign:
        # Every one, with its version (the gap names only as many as fit).
        covered["foreign_packages"] = [
            {
                "package": key.rsplit(" ", 1)[0],
                "arch": key.rsplit(" ", 1)[1] if " " in key else None,
                "version": v,
            }
            for key, v in foreign.items()
        ]
    return covered


def system_gaps(snapshot: Snapshot) -> list[str]:
    """What the checked machine's system means for the checks (checker.family)."""
    host = snapshot.sections.get("host")
    packages = snapshot.sections.get("packages")
    managers = {
        str(item.get("manager"))
        for item in (packages.items.values() if packages else ())
        if isinstance(item, dict) and item.get("manager")
    }
    found = family.system(host.items.get("os") if host else None)
    return family.coverage_gaps(found, managers) + family.foreign_gap(
        family.foreign_packages(snapshot)
    )


def web_gaps(snapshot: Snapshot) -> list[str]:
    """What the web checks couldn't see: access logs not chosen at setup,
    no audit log for program starts, logs in a format not recognised."""
    gaps: list[str] = []
    web = snapshot.live.get("web_logs_summary")
    if web and not web.get("access_logs_opted_in") and web.get("access_found"):
        gaps.append(
            "web access logs not collected (not chosen at setup): web checks use error logs,"
            " processes and audit records only"
        )
    if snapshot.live.get("exec_records_unavailable"):
        gaps.append(
            "no audit log: earlier program starts by web accounts can't be checked"
            " (docs/auditd-web.rules sets auditd up for them)"
        )
    elif (snapshot.live.get("exec_records_summary") or {}).get("starts") == 0:
        gaps.append(
            "no program starts in the audit log: auditd isn't recording them, so earlier"
            " ones by web accounts can't be checked (docs/auditd-web.rules)"
        )
    requests = snapshot.live.get("web_requests") or {}
    for name, unparsed in sorted((requests.get("unparsed") or {}).items()):
        if unparsed * 2 > (requests.get("lines") or {}).get(name, 0):
            gaps.append(f"web log format not recognised: {name} ({unparsed} lines)")
    return gaps


def count(findings: list[dict[str, Any]]) -> dict[str, int]:
    """Findings by category and band, suppressed ones left out."""
    counts: dict[str, int] = {}
    for finding in findings:
        if finding.get("suppressed_by"):
            continue
        key = f"{finding['category']}/{finding['band']}"
        counts[key] = counts.get(key, 0) + 1
    return counts


def evaluate(
    context: Context,
    prior: tuple[float, str],
    whitelist: Whitelist | None = None,
    today: date | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any], dict[str, Any] | None]:
    """The checks over a context, the whitelist over their findings, and the
    score: the findings (as stored, suppressed ones marked), which checks
    ran, the score, and what the whitelist did. What `analyze` stores, and
    what the golden reports pin (tests/golden)."""
    raised, raised_by = _exposures(context)
    findings, ran = run_checks(context)
    found = [f.as_dict() for f in findings]
    mark_since_previous(context, found)
    # Core findings a pack names weigh as it says while its detection counts.
    try:
        raise_referenced(context, found, ran)
    except Exception as exc:  # a broken pack must not stop the analysis
        context.gaps.append(f"threat packs' references to checks failed: {type(exc).__name__}")
    applied = (
        whitelist.apply(found, today, context.events, span_of(context))
        if whitelist is not None
        else None
    )
    attack.mark(found)  # after the whitelist: the final band decides
    chains = find_chains(found, context.events, context.previous_time)
    scored = score(found, prior[0], chains, raised, raised_by) | {
        "prior_source": prior[1],
        "chains": chains,
    }
    return found, ran, scored, applied


def span_of(context: Context) -> dict[str, Any]:
    """The collections the findings compare: the baseline's, the previous one and this one
    (controller clock), for a maintenance window over the work done between them
    (Whitelist._span)."""
    return {
        "baseline": context.baseline_time,
        "previous": context.previous_time,
        "collected": context.collected_at,
    }


def mark_since_previous(context: Context, found: list[dict[str, Any]]) -> None:
    """`since_previous` on a finding made, for certain, between the previous collection and
    this one, so a window over a deploy needs only a collection just before it, not a new
    baseline. Every section it rests on is as it was at the baseline in the previous
    collection (both read whole), and every change it cites is in the comparison with that
    collection: whatever it holds came after. Not judged key by key: a key changed field by
    field, or an evidence list cut short, could hide an older change (#283's reviews). A
    finding's `new` also holds when that can't be told, so it isn't used."""
    diffs = context.since_previous
    if diffs is None or context.previous_time is None:
        return
    same_as_baseline: dict[str, bool] = {}
    apart = context.previous_time != context.baseline_time  # the previous isn't the baseline
    if apart:
        if context.previous_snapshot is None or context.baseline_snapshot is None:
            return
        # compare() names only sections with a difference or a note (one in only one of the
        # two is named, not comparable): a section it leaves out is the same in both.
        between = compare(context.baseline_snapshot, context.previous_snapshot)
        for section, diff in between.items():
            same_as_baseline[section] = bool(diff.get("comparable", False)) and not any(
                diff.get(kind) for kind in ("added", "removed", "changed")
            )
    for finding in found:
        changes = [e["change"] for e in finding.get("evidence") or [] if "change" in e]
        if not changes:
            continue

        def made_since(ref: list) -> bool:
            if len(ref) != 4:
                return False
            _, section, key, how = ref
            if apart and not same_as_baseline.get(section, True):
                return False
            diff = diffs.get(section) or {}
            if not diff.get("comparable", False) or diff.get("nft_json"):
                return False
            kind = {"added": "added", "removed": "removed"}.get(how, "changed")
            return key in (diff.get(kind) or {})

        if all(made_since(ref) for ref in changes):
            finding["since_previous"] = True


def _exposures(context: Context) -> tuple[float, list[dict[str, Any]]]:
    """Each pack's exposure, judged once (for the pack check, on the
    context) and what together they add to the prior (DESIGN.md §11.2)."""
    from checker.packs.exposure import (
        NOT_AFFECTED,
        NOT_COVERED,
        UNKNOWN_RELEASE,
        judge,
        prior_raise,
    )
    from checker.packs.format import MAX_LR
    from checker.packs.mitigation import judge as judge_mitigations

    if not context.packs:
        return 0.0, []
    collected = parse_time(context.collected_at) if context.collected_at else None
    now = collected or datetime.now(UTC)
    processes = context.snapshot.live.get("processes", [])
    listing = context.snapshot.sections.get("packages")
    complete = listing is not None and listing.complete
    history = [
        {"time": e.corrected or e.time, "type": e.type, "fields": e.fields}
        for _, e in context.of("package.")
    ]
    earlier, partial = _earlier_listings(context)
    missing, unread = _put_back(context)
    history += [
        {"time": e.corrected or e.time, "type": e.type, "fields": e.fields} for e in missing
    ]
    whole = context.snapshot.sections.get("package_history")
    history_complete = whole is not None and whole.complete
    php = context.snapshot.sections.get("php_settings")
    php_complete = php is not None and php.complete
    web = _web_evidence(context) if any(p.exposure.applications for p in context.packs) else None
    context.exposures = []
    named = pack_names(context.packs, context.snapshot, context.baseline_snapshot)
    origins = context.pack_origins = pack_origins(
        context.snapshot, context.official, named,
        (context.previous_snapshot, context.baseline_snapshot),
        omarchy_machine(context.snapshot, context.baseline_snapshot),
    )  # fmt: skip
    for pack in context.packs:
        found = judge(
            pack, context.items("host"), context.items("packages"), processes, now, complete,
            history, earlier, history_complete, web, origins, unread, partial,
        )  # fmt: skip
        if found.status not in (NOT_AFFECTED, NOT_COVERED, UNKNOWN_RELEASE):
            found.mitigations = judge_mitigations(
                pack.mitigations, context.items("php_settings"), context.items("web_config"),
                php_complete,
            )  # fmt: skip
        context.exposures.append(found)
    raised = prior_raise(context.exposures, MAX_LR)
    raised_by = [
        {"pack": e.pack_id, "version": e.pack_version, "status": e.status,
         "share": round(e.share, 4), "ratio": e.likelihood_ratio, "log_raise": raised}
        for e in context.exposures
        if e.share > 0
    ]  # fmt: skip
    return raised, raised_by


def _earlier_listings(context: Context) -> tuple[list[tuple[datetime, dict, Any]], list[datetime]]:
    """The package listings of this server's earlier checks (package_log.of_this_server), each with
    when it was collected and the release it had then, and when those were collected that aren't
    whole. Of other checks than the previous one and the baseline's, only what a pack names."""
    from checker.packs.exposure import release_of

    names = {n for pack in context.packs for e in pack.exposure.packages for n in e.binary_names}
    found, partial = {}, []

    def add(collected: datetime | None, snap: Snapshot | None, every: bool) -> None:
        if collected is None or snap is None or "packages" not in snap.sections:
            return
        section = snap.sections["packages"]
        items = {
            key: item for key, item in section.items.items()
            if every or key.partition(" ")[0] in names
        }  # fmt: skip
        host = snap.sections["host"].items if "host" in snap.sections else {}
        found[collected] = collected, items, release_of(host)[0]
        if not section.complete:
            partial.append(collected)

    for when, snap in (
        (context.previous_time, context.previous_snapshot),
        (context.baseline_time, context.baseline_snapshot),
    ):
        add(parse_time(when) if when else None, snap, True)
    for check in _of_this_server(context):
        if check.collected not in found:
            add(check.collected, check.snapshot(), False)
    return list(found.values()), partial


def _of_this_server(context: Context) -> list[package_log.Check]:
    baseline = parse_time(context.baseline_time) if context.baseline_time else None
    return package_log.of_this_server(context.earlier_checks(), baseline)


def _put_back(
    context: Context,
) -> tuple[list[Event], dict[str, list[tuple[datetime, datetime]]]]:
    """The package history's lines that earlier checks read and this one didn't find, whatever
    took them away, and the times that no check's history covers, by package manager (John,
    2027-01-01): deleting the line for a fix mustn't make a server look exposed for less time."""
    checks = _of_this_server(context)
    gone = package_log.lost(context.events, [c.events for c in checks])
    lines = [e for one in gone.values() for e in (*one.early, *one.emptied, *one.holes)]
    return lines, package_log.unread(gone, context.events, checks)


def _web_evidence(context: Context) -> Any:
    """What the collection says about the web roots, for packs that judge
    applications by their version folders (plan A.2)."""
    from checker.packs.applications import WebEvidence

    section = context.snapshot.sections.get("web_files")
    live = context.snapshot.live
    earlier = []
    for when, snap in (
        (context.previous_time, context.previous_snapshot),
        (context.baseline_time, context.baseline_snapshot),
    ):
        collected = parse_time(when) if when else None
        if collected is not None and snap is not None and "web_files" in snap.sections:
            earlier.append((collected, snap.sections["web_files"].items))
    return WebEvidence(
        files=section.items if section is not None else {},
        complete=section is not None and section.complete,
        walks=live.get("web_walks"),
        roots=live.get("web_roots"),
        time_limit=bool(live.get("web_time_limit")),
        earlier=earlier,
    )


def official_results(
    store, row, identity, recipients, snapshot, baseline_snapshot, since_baseline, baseline_id,
    verifier, previous_snapshot=None, previous_id=None, packs=None,
) -> dict[str, Any] | None:  # fmt: skip
    """This collection's PAM module results: stored ones made against the
    same baseline, else (with a verifier) checked now and stored."""
    stored = load_official(store, row, identity)
    # Results that failed on this machine's side (network, time) are asked
    # again whenever a verifier is at hand.
    named = pack_names(packs, snapshot, baseline_snapshot)
    if stored_is_current(stored, baseline_id, retrying=verifier is not None, named=named):
        return stored
    if verifier is None or not (
        official_targets(snapshot, since_baseline, every=True)
        or config_targets(snapshot, since_baseline)
        or authselect_targets(snapshot, since_baseline)
        or wants_omarchy_names(snapshot, baseline_snapshot, named)
    ):
        return None
    previous_results = None
    if previous_id and previous_id != baseline_id:
        # The newest versions seen count only since the baseline, so the
        # baseline's own results (what it had seen before) don't.
        previous_results = load_official(store, store.bundle(previous_id), identity)
    # What earlier checks had found, from the last that stored results (one
    # analyzed with verify off, or with nothing to check, stored none).
    reported = None
    for earlier in reversed(usable_bundles(store, row["host"])):
        if earlier["started_at"] < row["started_at"]:
            reported = load_official(store, earlier, identity)
            if reported is not None:
                break
    results = verify_pam(
        snapshot, baseline_snapshot, since_baseline, verifier, baseline_id,
        previous_snapshot, previous_results, reported, named, stored,
    )  # fmt: skip
    store_official(store, row, recipients, results)
    return results


def official_notes(official: dict[str, Any] | None, changed: int) -> list[str]:
    """Why changed PAM modules weren't checked against the distribution's
    packages, for the assessment's notes."""
    if official is not None:
        notes = _unchanged_notes(official)
    else:
        notes = []
    if not changed:
        return notes
    if official is None:
        return [
            f"{changed} changed PAM module file(s) weren't checked against the distribution's"
            " own packages (verify is off, or this collection wasn't checked)"
        ]
    counted = official_counts(official)
    notes += [
        f"{count} changed PAM module file(s) couldn't be checked against the distribution's"
        f" own packages: {reason}"
        for reason, count in sorted(counted["not_checked"].items())
    ]
    if counted.get("baseline_owner_unknown"):
        notes.append(
            "the baseline is from before the checker recorded who owns each PAM module, so a"
            " module moved to another package since then can't be ruled out until a new"
            " baseline is taken"
        )
    return notes


def _unchanged_notes(official: dict[str, Any]) -> list[str]:
    """Unchanged modules that couldn't be checked: a module swapped before
    the baseline wouldn't show there, so the coverage says so (#189, V.7)."""
    reasons = official_counts(official).get("unchanged_not_checked") or {}
    return [
        f"{count} PAM module file(s) couldn't be checked against the distribution's own"
        f" packages, so a module swapped before the first check wouldn't show there: {reason}"
        for reason, count in sorted(reasons.items())
    ]


def official_summary(official: dict[str, Any] | None) -> dict[str, Any] | None:
    return None if official is None else official_counts(official)


def packs_applied(packs: list[Any] | None) -> list[dict[str, Any]]:
    """The threat packs an analysis applied, as it records them: id and
    version (a version's content is pinned once accepted, plan 4.2)."""
    return [{"id": p.id, "version": p.version} for p in packs or []]


def exposure_records(exposures: list[Any]) -> list[dict[str, Any]]:
    """Each pack's exposure as an assessment keeps it (for the report's
    timeline and a run's "needs a look"); `judged` is False for one that
    can't be judged only because the package listing was collected in part
    (none of the pack's packages seen vulnerable or unjudgeable, none
    removed): a gap, counted as exposed for the prior only."""
    from checker.packs.exposure import CANT_JUDGE, VULNERABLE

    def judged(e) -> bool:
        if e.status != CANT_JUDGE or e.removed_at or (e.fixed_at and not e.packages):
            return True
        # An install that can't be judged only because its web root's walk was
        # cut short is a gap, as a package listing collected in part is.
        apps = [a for a in getattr(e, "applications", []) if not getattr(a, "walk_cut", False)]
        return any(p.status in (CANT_JUDGE, VULNERABLE) for p in [*e.packages, *apps])

    return [
        {
            "pack": e.pack_id,
            "version": e.pack_version,
            "status": e.status,
            "share": round(e.share, 4),
            "window_start": e.window_start or None,
            "window_end": e.window_end,
            "exposed_from": e.exposed_from,
            "exposed_until": e.exposed_until,
            "fix_time_exact": e.fix_time_exact,
            "judged": judged(e),
        }
        | _application_fields(e)
        for e in exposures
    ]


def _application_fields(e: Any) -> dict[str, Any]:
    """Only where there is something to say, so a packages-only pack's
    record is as before (plan A.3): `partial: web_roots` when a web root's
    walk was cut short (a record without it that can't be judged saw only
    part of the package listing), and each install of the pack's
    applications, worst first."""
    fields: dict[str, Any] = {}
    if getattr(e, "applications_partial", False):
        both = getattr(e, "packages_partial", False)
        fields["partial"] = "web_roots_and_packages" if both else "web_roots"
    if installs := _worst_first(e):
        fields["applications"] = [_install_record(a) for a in installs][:MAX_INSTALLS]
        if len(installs) > MAX_INSTALLS:
            fields["applications_more"] = len(installs) - MAX_INSTALLS
    return fields


MAX_INSTALLS = 20
_INSTALL_ORDER = ("vulnerable", "can't judge", "fixed", "not affected")


def _worst_first(exposure: Any) -> list[Any]:
    installs = list(getattr(exposure, "applications", []))
    rank = {s: n for n, s in enumerate(_INSTALL_ORDER)}
    return sorted(installs, key=lambda a: (rank.get(a.status, 9), a.path))


def _install_record(install: Any) -> dict[str, Any]:
    # Paths, versions and reasons come from the server's folder names: bounded.
    return {
        "name": install.name,
        "path": install.path[:500],
        "version": install.version[:100],
        "status": install.status,
        "fixed": install.fixed,
        "why": install.why[:300],
        "versions_seen": [v[:100] for v in install.folders[:20]],
        "fixed_since": install.fixed_since,
    }


def _coverage(row: Any, identity: x25519.Identity, parsed: Any, snapshot: Snapshot) -> dict:
    """coverage, which a collection it can't make sense of doesn't stop
    (GHSA-96cr-658g-hm2c)."""
    try:
        return coverage(row, identity, parsed.events, parsed.summary, snapshot)
    except Exception as exc:  # noqa: BLE001 - said in the coverage
        if record_shapes.STRICT:
            raise
        return {
            "gaps": [f"coverage couldn't be worked out ({type(exc).__name__})"],
            "log_reach": {},
        }


def analyze(
    store: Store,
    host: str,
    identity: x25519.Identity,
    recipients: list[str],
    bundle_id: str | None = None,
    prior: tuple[float, str] = (DEFAULT_PRIOR, "default"),
    whitelist: Whitelist | None = None,
    packs: list[Any] | None = None,
    pack_problems: list[str] | None = None,
    verifier: Any = None,
) -> dict[str, Any]:
    """Run every check on a host's bundle (by default its latest), score
    the findings from `prior` (value, source) and store the assessment;
    returns it. `packs` are the threat packs in force, `pack_problems` why
    any kept one isn't among them (checker.packs.store.in_force): coverage
    gaps, since what they would have found isn't looked for. `verifier`
    (checker.verify.Verifier) checks changed PAM modules against the
    distribution's packages when this collection's results aren't stored
    yet; without one (a report rebuilt, the step turned off) only stored
    results are used, and nothing is downloaded."""
    found = changes(store, host, identity, recipients, bundle_id)
    row = store.bundle(found.bundle_id)
    snapshot = snapshot_of(store, row, identity, recipients)
    parsed = load_events(store, row, identity)
    if parsed is None:
        parsed = parse_bundle(row, identity)
        store_parsed(store, row, recipients, parsed)
    since_baseline = since_previous = None
    previous_time = previous_id = None
    previous_snapshot = None
    no_baseline = "no baseline yet"
    notes = list(found.notes)
    for comparison in found.comparisons:
        if comparison.newer:
            notes.append(
                f"the baseline ({comparison.bundle_id}) is newer than this bundle: change-based"
                " checks didn't run"
            )
            no_baseline = "the baseline is newer than this bundle"
            continue
        if comparison.label == "baseline":
            since_baseline = comparison.differences
        else:
            since_previous = comparison.differences
            previous_time = store.bundle(comparison.bundle_id)["started_at"]
            previous_id = comparison.bundle_id
            previous_snapshot = snapshot_of(
                store, store.bundle(comparison.bundle_id), identity, recipients
            )
            if comparison.bundle_id == found.baseline_id:
                since_baseline = comparison.differences
    baseline_time = baseline_snapshot = None
    if since_baseline is not None and found.baseline_id:
        baseline_row = store.bundle(found.baseline_id)
        baseline_time = baseline_row["started_at"]
        baseline_snapshot = snapshot_of(store, baseline_row, identity, recipients)
    if found.baseline_id == row["id"] and not found.first:
        no_baseline = "this bundle is the baseline"
    if found.first:
        notes.append(
            "this is the host's first analysis and its baseline: change-based checks start"
            " from the next one"
        )

    loaded: list[list[Event]] = []

    baseline_loaded: list[list[Event]] = []

    def baseline_events() -> list[Event]:
        """The baseline bundle's own events, loaded once if a check asks; none when this
        bundle is compared with no baseline (or is it)."""
        if baseline_time is None:
            return []
        if not baseline_loaded:
            baseline_loaded.append(
                events_of(store, store.bundle(found.baseline_id), identity, recipients)
            )
        return baseline_loaded[0]

    def earlier() -> list[list[Event]]:
        """Earlier bundles' events, loaded once however many checks ask."""
        if not loaded:
            rows = [r for r in usable_bundles(store, host) if r["started_at"] < row["started_at"]]
            loaded.append([events_of(store, r, identity, recipients) for r in rows])
        return loaded[0]

    def earlier_times() -> list[str]:
        """When each of earlier()'s bundles was collected."""
        rows = usable_bundles(store, host)
        return [r["started_at"] for r in rows if r["started_at"] < row["started_at"]]

    def earlier_checks() -> list[package_log.Check]:
        """Each of earlier()'s bundles, with when it was collected and whether it read the
        package history whole."""

        def whole(bundle: Any) -> bool:
            if bundle["id"] not in read_whole:
                seen = snapshot_of(store, bundle, identity, recipients)
                section = seen.sections.get("package_history") if seen is not None else None
                read_whole[bundle["id"]] = section is not None and section.complete
            return read_whole[bundle["id"]]

        rows = [r for r in usable_bundles(store, host) if r["started_at"] < row["started_at"]]
        return [
            package_log.Check(
                events,
                collected,
                partial(whole, r),
                partial(snapshot_of, store, r, identity, recipients),
            )
            for r, events in zip(rows, earlier(), strict=True)
            if (collected := parse_time(r["started_at"])) is not None
        ]

    read_whole: dict[str, bool] = {}

    official = official_results(
        store, row, identity, recipients, snapshot, baseline_snapshot, since_baseline,
        found.baseline_id, verifier, previous_snapshot, previous_id, packs,
    )  # fmt: skip
    notes += official_notes(official, len(official_targets(snapshot, since_baseline)))

    # The account this run logged in as (its stored session): known even
    # when the own-session filter couldn't tie its login to it (NAT, and its
    # key didn't settle it).
    session_text = open_text(row["session"], identity)
    session = (json.loads(session_text) or {}) if session_text else {}
    scanner = session.get("user")

    context = Context(
        host=host,
        bundle_id=row["id"],
        events=parsed.events,
        snapshot=snapshot,
        baseline_id=found.baseline_id,
        since_baseline=since_baseline,
        since_previous=since_previous,
        earlier_events=earlier,
        earlier_times=earlier_times,
        earlier_checks=earlier_checks,
        baseline_events=baseline_events,
        scanner=scanner,
        scanner_new=session.get("account") == "new",
        previous_time=previous_time,
        no_baseline=no_baseline,
        previous_snapshot=previous_snapshot,
        baseline_time=baseline_time,
        baseline_snapshot=baseline_snapshot,
        packs=list(packs or []),
        collected_at=row["started_at"],
        official=official,
        outside=session.get("outside") if isinstance(session.get("outside"), dict) else None,
    )
    found_dicts, ran, scored, applied = evaluate(context, prior, whitelist)
    counts = count(found_dicts)
    assessment = {
        "format": ASSESSMENT_FORMAT,
        "host": host,
        "bundle_id": row["id"],
        "analysed_at": datetime.now(UTC).isoformat(),
        "checks_version": CHECKS_VERSION,
        "versions": {
            "checks": CHECKS_VERSION,
            "parser": PARSER_VERSION,
            "snapshot": SNAPSHOT_VERSION,
            "scoring": SCORING_VERSION,
        },
        "baseline_id": found.baseline_id,
        "baseline_set_now": found.baseline_set_now,
        "previous_time": previous_time,
        "span": span_of(context),
        "notes": notes,
        "counts": counts,
        "score": scored,
        "whitelist": applied,
        # The threat packs applied, so the analysis can be reproduced.
        "packs": packs_applied(packs),
        "packs_not_applied": list(pack_problems or []),
        "official_files": official_summary(official),
        "exposures": exposure_records(context.exposures),
        "findings": found_dicts,
        "checks": ran,
        "coverage": _coverage(row, identity, parsed, snapshot),
        # For the server's page only: no finding, and nothing in the score (John, 2026-12-26).
        "only_older_key_exchange": session.get("only_older_key_exchange") is True,
    }
    assessment["coverage"]["gaps"] += [
        f"threat pack not applied: {problem}" for problem in pack_problems or []
    ] + context.gaps
    store_assessment(store, row, recipients, assessment)
    return assessment


def store_assessment(store: Store, row: Any, recipients: list[str], assessment: dict) -> Path:
    """Encrypt the assessment beside the bundle and record it (append-only:
    each analysis is kept, so a re-analysis with new checks doesn't erase
    what an earlier one said)."""
    keys = [x25519.Recipient.from_str(r) for r in recipients]
    cipher = pyrage.encrypt(gzip.compress(json.dumps(assessment).encode()), keys)
    digest = hashlib.sha256(cipher).hexdigest()
    target = Path(row["path"]).with_name(
        Path(row["path"]).name.removesuffix(".age") + f".assessment-{digest[:16]}.age"
    )
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "wb") as out:
            out.write(cipher)
            out.flush()
            os.fsync(out.fileno())
    store.record_assessment(
        {
            "bundle_id": row["id"],
            "host": row["host"],
            "at": assessment["analysed_at"],
            "checks_version": CHECKS_VERSION,
            "baseline_id": assessment["baseline_id"],
            "path": str(target),
            "ciphertext_sha256": digest,
            "summary": seal_text(
                json.dumps(
                    {
                        "counts": assessment["counts"],
                        "probability": (assessment.get("score") or {}).get("probability"),
                        "band": (assessment.get("score") or {}).get("band"),
                    }
                ),
                recipients,
            ),
        }
    )
    return target


def load_assessment(
    store: Store, bundle_id: str, identity: x25519.Identity, which: int = -1
) -> dict | None:
    """The latest stored assessment of a bundle (or another, by position)."""
    rows = store.assessments(bundle_id)
    if not rows:
        return None
    row = rows[which]
    cipher = Path(row["path"]).read_bytes()
    if hashlib.sha256(cipher).hexdigest() != row["ciphertext_sha256"]:
        raise EvidenceError(f"the stored assessment of {bundle_id} doesn't match its recorded hash")
    return json.loads(gzip.decompress(pyrage.decrypt(cipher, [identity])))
