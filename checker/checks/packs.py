"""Exposure to the threats the packs in force describe (DESIGN.md §8.14,
plan 4.3): findings in the exposure category, rated apart from the
compromise probability; the exposure itself raises the prior instead
(checker/scoring.py). The judging is checker/packs/exposure.py."""

from __future__ import annotations

from datetime import datetime

from checker.checks import EXPOSURE, Context, Finding, check
from checker.family import plain
from checker.packs.exposure import CANT_JUDGE, FIXED, NOT_COVERED, UNKNOWN_RELEASE, VULNERABLE
from checker.packs.mitigation import IN_PLACE, MISSING, NOT_SEEN, normal

MAX_PIDS = 10  # processes named in one stale-code finding


def _threat(item) -> list[str] | None:
    """The pack's techniques for its threat: given only to findings that say the host is or was
    exposed (ATT&CK plan, decision 10). None when it names none."""
    return list(getattr(item, "attack", None) or []) or None


def _days(start: str, until: str | None, now: str | None) -> str:
    try:
        end = datetime.fromisoformat(until or now or start)
        seconds = (end - datetime.fromisoformat(start)).total_seconds()
    except (ValueError, TypeError):
        return "an unknown time"
    return f"{seconds / 86400:.1f} days"


def _untold(item, named: str, origins) -> list[str]:
    """Coverage lines for the packages judged as Arch's whose build may be another's."""
    if origins is None:
        return []
    names = item.untold
    reasons = (
        ({n for n in names if n in origins.unknown},
         f"came from Omarchy's own repository isn't known ({origins.why_unknown})"),
        ({n for n in names if n in origins.unrecorded},
         "was built on the machine isn't recorded in this collection"),
        ({n for n in names if n not in origins.omarchy} if origins.others else set(),
         "came from another repository isn't known: the server also uses"
         f" {', '.join(plain(r) for r in origins.others[:5])}"
         + (f" and {len(origins.others) - 5} more" if len(origins.others) > 5 else "")),
    )  # fmt: skip
    return [
        f"pack {named}: whether {', '.join(sorted(about)[:5])}"
        + (f" and {len(about) - 5} more" if len(about) > 5 else "")
        + f" {why}; judged as Arch's"
        for about, why in reasons
        if about
    ]


@check("pack.detection", "A threat pack's own detection, while the host was exposed")
def detection(context: Context) -> list[Finding]:
    """The packs' own rules over events and the snapshot
    (checker/packs/detect.py); their references to core checks are applied
    after every check has run (checker/assess.py)."""
    from checker.packs.detect import own_detections

    return own_detections(context)


@check(
    "pack.exposure",
    "Exposure to a threat a pack describes",
    variants=("vulnerable", "cant_judge", "was_exposed", "stale_code", "mitigation_missing"),
)
def exposure(context: Context) -> list[Finding]:
    found = []
    for item in context.exposures:
        named = f"{item.pack_id} v{item.pack_version}"
        pack = f"pack:{item.pack_id}"
        if item.status in (NOT_COVERED, UNKNOWN_RELEASE):
            context.gaps.append(
                f"pack {named} has no entry for this host's release ({item.release})"
            )
            continue
        context.gaps += _untold(item, named, context.pack_origins)
        for judged in item.packages:
            entities = [f"package:{judged.name}", pack]
            if judged.status == VULNERABLE:
                against = f"the fix {judged.fixed}" if judged.fixed else "a fix (none released yet)"
                found.append(
                    Finding(
                        "pack.exposure",
                        "A package is vulnerable to a threat a pack describes",
                        EXPOSURE,
                        "high",
                        f"{judged.name} {judged.version} is before {against} ({named})",
                        entities,
                        [{"item": ["packages", judged.key]}],
                        variant="vulnerable",
                        pack_attack=_threat(item),
                    )
                )
            elif judged.status == CANT_JUDGE:
                found.append(
                    Finding(
                        "pack.exposure",
                        "A package's version can't be judged against a threat pack",
                        EXPOSURE,
                        "medium",
                        f"{judged.name} {judged.version}: {judged.why} ({named}); counted as"
                        " exposed",
                        entities,
                        [{"item": ["packages", judged.key]}],
                        variant="cant_judge",
                    )
                )
        found += _applications(item, named, pack, context)
        # The package listing's own gap, said whatever the applications add.
        listing_gap = item.packages_partial or (
            not item.applications and not item.applications_partial
        )
        if (
            item.status == CANT_JUDGE
            and listing_gap
            and not any(p.status == CANT_JUDGE for p in item.packages)
        ):
            context.gaps.append(
                f"pack {named}: the package listing wasn't collected whole, so a vulnerable"
                " package may be missing from it; counted as exposed"
            )
            found.append(
                Finding(
                    "pack.exposure",
                    "A package's version can't be judged against a threat pack",
                    EXPOSURE,
                    "medium",
                    f"the package listing wasn't collected whole ({named}): counted as exposed",
                    [pack],
                    [],
                    variant="cant_judge",
                )
            )
        if item.status == FIXED and item.exposed_from:
            found.append(_was_exposed(item, named, pack, context.collected_at))
        if item.stale:
            found.append(_stale(item, named, pack))
        found += _mitigations(item, named, pack, context)
    return found


def _mitigations(item, named: str, pack: str, context: Context) -> list[Finding]:
    """A pack's mitigation not in place: high while the host is vulnerable
    or can't be judged (the fix isn't known to be there), medium once
    fixed (a mitigation can also cover a flaw not yet fixed)."""
    found = []
    for mitigation in item.mitigations:
        if mitigation.status == NOT_SEEN:
            context.gaps.append(
                f"pack {named}: mitigation {mitigation.id} not seen ({mitigation.why})"
            )
            continue
        if mitigation.status == IN_PLACE:
            # The sites' .user.ini and .htaccess in the web roots walked are
            # among the settings read (plan 4.4c); others, and ini_set, aren't.
            context.gaps.append(
                f"pack {named}: mitigation {mitigation.id} is in place in the settings read;"
                " a site outside the web roots examined (its .user.ini or .htaccess), or an"
                " application changing it as it runs (ini_set), could set it back, and those"
                " aren't seen"
            )
            continue
        if mitigation.status != MISSING:
            continue
        wrong = [p for p in mitigation.places if normal(p.value) != normal(mitigation.expect)]
        shown = "; ".join(
            f"{p.where}: {p.value}"
            + (" (PHP's default: set in no file)" if p.source == "PHP's default" else "")
            for p in wrong[:5]
        )
        found.append(
            Finding(
                "pack.exposure",
                "A threat pack's mitigation isn't in place",
                EXPOSURE,
                "high" if item.status in (VULNERABLE, CANT_JUDGE) else "medium",
                f"{mitigation.setting} should be {mitigation.expect} ({mitigation.id}, {named}):"
                f" {shown}",
                [f"setting:{mitigation.setting}", pack],
                [],
                variant="mitigation_missing",
                pack_attack=_threat(item),
            )
        )
    return found


def _applications(item, named: str, pack: str, context: Context) -> list[Finding]:
    """Installs of a pack's applications (plan A.2): vulnerable or not
    judged, and what the collection can't show."""
    found = []
    for name in dict.fromkeys(a.name for a in item.applications):
        context.gaps.append(
            f"pack {named}: {name}'s running version is read from the newest version folder on"
            " disk; an upgrade unpacked but not finished reads as the new version"
        )
    if item.applications_shallow:
        from checker.packs.applications import INSTALL_DEPTH

        roots = ", ".join(item.applications_shallow)
        context.gaps.append(
            f"pack {named}: the walk of {roots} was cut short; every folder down to"
            f" {INSTALL_DEPTH} levels below it was listed, so any install there would have been"
            " found, but one deeper than that wouldn't be"
        )
    for install in item.applications:
        entities = [f"application:{install.name}", pack]
        evidence = [{"item": ["web_files", install.evidence]}] if install.evidence else []
        if install.status == VULNERABLE:
            found.append(
                Finding(
                    "pack.exposure",
                    "An application is vulnerable to a threat a pack describes",
                    EXPOSURE,
                    "high",
                    f"{install.name} {install.version} at {install.path}: {install.why} ({named})",
                    entities,
                    evidence,
                    variant="vulnerable",
                    pack_attack=_threat(item),
                )
            )
        elif install.status == CANT_JUDGE:
            found.append(
                Finding(
                    "pack.exposure",
                    "An application's version can't be judged against a threat pack",
                    EXPOSURE,
                    "medium",
                    f"{install.name} at {install.path}: {install.why} ({named}); counted as"
                    " exposed",
                    entities,
                    evidence,
                    variant="cant_judge",
                )
            )
    if item.applications_partial and item.status == CANT_JUDGE:
        apps = [a for p in context.packs if p.id == item.pack_id for a in p.exposure.applications]
        names = ", ".join(dict.fromkeys(a.name for a in apps)) or "its applications"
        context.gaps.append(
            f"pack {named}: a web root's walk was cut short, so an install of {names} may be"
            " missing from it; counted as exposed"
        )
        if not any(a.status == CANT_JUDGE for a in item.applications):
            found.append(
                Finding(
                    "pack.exposure",
                    "An application's version can't be judged against a threat pack",
                    EXPOSURE,
                    "medium",
                    f"a web root's walk was cut short, so an install of {names} may be missing"
                    f" ({named}): counted as exposed",
                    [pack],
                    [],
                    variant="cant_judge",
                )
            )
    return found


def _was_exposed(item, named: str, pack: str, collected_at: str | None) -> Finding:
    if item.exposed_until is None:
        why = (
            "a service still runs code from before the fix"
            if item.stale
            else "when the fix was installed isn't known"
        )
        summary = f"exposed from {item.exposed_from[:16]}, and still taken to be: {why} ({named})"
    elif item.fix_time_exact:
        what = (
            f"the vulnerable package was removed at {item.removed_at[:16]}"
            if item.removed_at
            else f"the fix was installed at {(item.fixed_at or '')[:16]}"
        )
        closed = (
            item.window_end
            and item.exposed_until
            and item.exposed_until < (item.removed_at or item.fixed_at or "")
        )
        until = (
            f"until the window closed at {item.exposed_until[:16]} ({what}, after it)"
            if closed
            else f"until {what}"
        )
        summary = (
            f"exposed from {item.exposed_from[:16]} {until} (the package history):"
            f" {_days(item.exposed_from, item.exposed_until, collected_at)},"
            f" {round(item.share * 100)}% of the window so far ({named})"
        )
    else:
        closed = bool(item.window_end and item.fixed_at and item.fixed_at > item.window_end)
        if item.fix_source == "applications":
            ending = (
                f"until the window closed at {item.exposed_until[:16]} (the fixed version's"
                " folder was written after it)"
                if closed
                else f"until the fixed version's folder was written, by"
                f" {item.exposed_until[:16]} at the latest (it may have come earlier)"
            )
        elif item.fix_source == "history":
            ending = (
                f"until the window closed at {item.exposed_until[:16]} at the latest (it was fixed"
                " or removed before the package history says when)"
                if closed
                else f"until it was fixed or removed, by {item.exposed_until[:16]} at the latest"
                " (before the package history says when)"
            )
        elif item.fix_source == "unseen":
            ending = (
                f"until the window closed at {item.exposed_until[:16]} at the latest (it was"
                " replaced or removed, and the package history doesn't say when)"
                if closed
                else f"until it was replaced or removed, by {item.exposed_until[:16]} at the"
                " latest (the package history doesn't say when)"
            )
        else:
            ending = (
                f"until the window closed at {item.exposed_until[:16]} (the fix was installed"
                " after it, at the latest at its last install or update)"
                if closed
                else f"until the fix was installed, by {item.exposed_until[:16]} at the latest"
                " (its last install or update; it may have come earlier)"
            )
        summary = (
            f"exposed from {item.exposed_from[:16]} {ending}: at most"
            f" {_days(item.exposed_from, item.exposed_until, collected_at)},"
            f" {round(item.share * 100)}% of the window so far ({named})"
        )
    return Finding(
        "pack.exposure",
        "The host was exposed to a threat while it was active",
        EXPOSURE,
        "low",
        summary,
        [pack],
        [{"item": ["packages", p.key]} for p in item.packages]
        + [{"item": ["web_files", a.evidence]} for a in item.applications if a.evidence],
        variant="was_exposed",
        pack_attack=_threat(item),
    )


def _stale(item, named: str, pack: str) -> Finding:
    """One finding for every process of the pack's services still on old
    code (a pool of PHP workers is one service)."""
    pids = [p.get("pid") for p in item.stale]
    programs = sorted({str(p.get("comm")) for p in item.stale})
    starts = sorted(str(p.get("start_time")) for p in item.stale if p.get("start_time"))
    replaced = any(p.get("exe_deleted") for p in item.stale)
    shown = ", ".join(str(pid) for pid in pids[:MAX_PIDS])
    more = f" and {len(pids) - MAX_PIDS} more" if len(pids) > MAX_PIDS else ""
    how = (
        ": its program file was replaced under it"
        if replaced
        else " started before the fixed package's current version was installed: it runs older code"
        " than installed, from before the fix unless the fix came earlier"
    )
    return Finding(
        "pack.exposure",
        "A service may still run code from before a threat's fix",
        EXPOSURE,
        "high" if replaced else "medium",
        f"{', '.join(programs)} (pid {shown}{more}){how}; restart it ({named})",
        [*(f"program:{p}" for p in programs), *(f"pid:{pid}" for pid in pids), pack],
        [{"live": ["processes", pid]} for pid in pids[:MAX_PIDS]],
        starts[0] if starts else None,
        starts[-1] if starts else None,
        variant="stale_code",
        pack_attack=_threat(item),
    )
