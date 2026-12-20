"""Scoring (DESIGN.md §11): how likely it is that a host is compromised,
from its findings' likelihood ratios.

    log-odds = log-odds(prior) + Σ contributions
    probability = 1 / (1 + e^-log-odds)

Each compromise-indicator finding contributes the log of its likelihood
ratio: how much more likely it is on a compromised host than on a clean
one. Hygiene and exposure findings are rated separately and never move the
probability (DESIGN.md §2 principle 9).

The ratios live here and only here, so calibration changes one table and
the golden reports show the effect."""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Any

SCORING_VERSION = 8  # 2: chains; 3: threat packs' ratios (plan 4.5); 4: no account in a
# chain's title (the server names accounts: it's in the chain, shown as the server's); 5: the
# finding for an update's PAM modules joins no group (#189); 6: nor those for config
# files an update or a new package explains (#250); 7: a one-off window over the work between two
# collections makes its medium and low findings informational (DD.4), so stored analyses are
# scored again; 8: low findings together add at most log 3 (plans/first-check-scoring-plan,
# John 2026-12-20)

DEFAULT_PRIOR = 0.02  # DESIGN.md §11.2

# Default likelihood ratio by band (DESIGN.md §11.1).
BAND_RATIOS = {"critical": 100.0, "high": 20.0, "medium": 4.0, "low": 1.5, "info": 1.0}

# Per-check overrides, (check, variant) -> ratio, where calibration shows a
# check's band misjudges it (2.10). A variant of None covers the whole check.
OVERRIDES: dict[tuple[str, str | None], float] = {}

# The most that the rest of a group, or of a family, can add to its
# strongest finding: one behaviour seen by several checks, or one check
# firing many times, is still about one thing (DESIGN.md §11.3).
EXTRA = math.log(2)

# Weak findings together: everything those with a ratio no higher than the low band's add,
# after the group and family caps, is at most WEAK_CEILING. On a server people work on some
# weak findings are close to certain, so several from different checks are far less telling
# than their product: four ordinary lows took a clean first check to Elevated. A finding whose
# ratio is above the low band's (a medium's or above, or one a pack raised above it), a weak one
# in a group a stronger one leads, and chains count as before. Lows alone stay Low only while
# the prior is under about 3.6% (plans/first-check-scoring-plan-2026-12-20.md, John 2026-12-20).
WEAK_RATIO = BAND_RATIOS["low"]
WEAK_CEILING = math.log(3)

# A finding that may be wrong (its section wasn't fully collected) counts
# half its log ratio.
UNCERTAIN_WEIGHT = 0.5

# Entities that name one concrete thing on the host: findings sharing one
# are one behaviour seen by several checks (a set-user-ID shell in /tmp is
# both a scratch-place program and a privileged file). Accounts and program
# names are left out: a new key for root and a direct root login are two
# signals, not one.
GROUPING_ENTITIES = ("path:", "pid:")

# Probability bands (DESIGN.md §11.4), highest first.
PROBABILITY_BANDS = ((0.90, "Critical"), (0.50, "High"), (0.10, "Elevated"), (0.0, "Low"))

# Each band's one name in words, on the web pages and in the reports (decision 3 of
# plans/ui-polish-plan-2026-12-12.md, John, 2026-12-12). The command line keeps the bare band,
# which scripts read. A finding's own rating is another scale.
BAND_PHRASES = {
    "Critical": "Strong signs of a break-in",
    "High": "Signs of a break-in",
    "Elevated": "Some warning signs",
    "Low": "No strong signs of a break-in",
}

COMPROMISE = "compromise indicator"


def band_phrase(band: object) -> str:
    """A band's words alone, "Some warning signs"; anything else as it is."""
    phrase = BAND_PHRASES.get(band) if isinstance(band, str) else None
    return phrase or str(band)


def band_named(band: object) -> str:
    """A band with its words beside it, as the reports print it: "Elevated: some warning signs".
    Anything else is returned as it is."""
    phrase = BAND_PHRASES.get(band) if isinstance(band, str) else None
    return f"{band}: {phrase[0].lower()}{phrase[1:]}" if phrase else str(band)


def prior_raise_of(raised_by: list[dict[str, Any]]) -> float:
    """The prior's log-odds raise a stored score's `raised_by` stands for,
    exactly as it was computed (checker/packs/exposure.py)."""
    return float(raised_by[0]["log_raise"]) if raised_by else 0.0


def ratio(finding: dict[str, Any]) -> float:
    if finding.get("maintenance"):
        # Planned work lowered its band: the band's ratio, whatever the
        # check's override says.
        return BAND_RATIOS[finding["band"]]
    own = BAND_RATIOS[finding["band"]]
    for key in ((finding["check"], finding.get("variant")), (finding["check"], None)):
        if key in OVERRIDES:
            own = OVERRIDES[key]
            break
    if finding.get("likelihood_ratio"):
        # A threat pack's (checker/packs/detect.py): its own detection's, or
        # a core finding's it raised, never below what the check says now.
        pack = float(finding["likelihood_ratio"])
        return max(pack, own) if finding.get("raised_by_pack") else pack
    return own


def logit(p: float) -> float:
    return math.log(p / (1 - p))


def probability_band(probability: float) -> str:
    return next(name for floor, name in PROBABILITY_BANDS if probability >= floor)


def score(
    findings: list[dict[str, Any]],
    prior: float = DEFAULT_PRIOR,
    chains: list[dict[str, Any]] | None = None,
    raised: float = 0.0,
    raised_by: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """The score of one assessment's findings (dicts, as stored). Sets
    `ratio` and `contribution` on each finding and returns the score:
    prior, log-odds, probability, band, contributors (largest first) and
    the separate hygiene and exposure rating. `raised` is what exposure to
    the threats in the packs adds to the prior's log-odds (DESIGN.md §11.2;
    checker/packs/exposure.py), `raised_by` what it came from."""
    if not 0 < prior < 1:
        raise ValueError(f"a prior must be between 0 and 1, not {prior}")
    counted = []
    for index, finding in enumerate(findings):
        finding["ratio"] = ratio(finding)
        finding["contribution"] = 0.0
        if finding["category"] != COMPROMISE or finding.get("suppressed_by"):
            continue
        weight = math.log(finding["ratio"])
        if weight <= 0:
            continue
        if finding.get("uncertain"):
            weight *= UNCERTAIN_WEIGHT
        counted.append(index)
        finding["contribution"] = weight
    capped = _apply_caps(findings, counted)
    # Chains (checker/correlate.py): findings that together tell an attack's
    # story add their chain's bonus, once per chain, on top.
    bonus = [(c, math.log(c["ratio"])) for c in chains or []]
    log_odds = (
        logit(prior)
        + raised
        + sum(findings[i]["contribution"] for i in counted)
        + sum(b for _, b in bonus)
    )
    probability = 1 / (1 + math.exp(-log_odds))
    total = sum(findings[i]["contribution"] for i in counted) + sum(b for _, b in bonus)
    contributors = sorted(
        (
            {
                "finding": i,
                "check": findings[i]["check"],
                "title": findings[i]["title"],
                "ratio": findings[i]["ratio"],
                "contribution": round(findings[i]["contribution"], 4),
                "share": round(findings[i]["contribution"] / total, 4) if total else 0.0,
                "capped": capped.get(i),
            }
            for i in counted
            if findings[i]["contribution"] > 0
        ),
        key=lambda c: (-c["contribution"], c["finding"]),
    )
    contributors += [
        {
            "finding": None,
            "check": f"chain:{c['chain']}",
            "title": c["title"],
            "ratio": c["ratio"],
            "contribution": round(b, 4),
            "share": round(b / total, 4) if total else 0.0,
            "capped": None,
            "chain": c,
        }
        for c, b in bonus
    ]
    contributors.sort(key=lambda c: -c["contribution"])
    for finding in findings:
        finding["contribution"] = round(finding["contribution"], 4)
    raise_fields = (
        {
            "raised_prior": round(1 / (1 + math.exp(-(logit(prior) + raised))), 4),
            "raised_by": raised_by or [],
        }
        if raised > 0
        else {}
    )
    return {
        "version": SCORING_VERSION,
        "prior": prior,
        **raise_fields,
        "log_odds": round(log_odds, 4),
        "probability": round(probability, 4),
        "band": probability_band(probability),
        "contributors": contributors,
        "hygiene_and_exposure": _rating(findings),
    }


def _key(finding: dict[str, Any]) -> tuple:
    """Content, never list position: the score mustn't depend on the order
    findings come in."""
    return (
        -finding["contribution"],
        finding["check"],
        finding.get("summary") or "",
        finding["title"],
        tuple(finding.get("entities") or ()),
    )


def _apply_caps(findings: list[dict[str, Any]], counted: list[int]) -> dict[int, str]:
    """Groups first: each group (findings about one file or process) is one
    behaviour, led by its strongest finding, the rest adding at most EXTRA.
    Then families, over the leads only: one check's leads add at most EXTRA
    beyond its strongest. Last, the weak findings together add at most
    WEAK_CEILING. A lead is chosen, among equally strong members,
    from the check with the fewest other leads, so a second, separate
    behaviour of that check isn't cut because the first was also seen by
    another check. Returns which findings a cap cut, and which cap."""
    by_check: dict[str, int] = defaultdict(int)
    for i in counted:
        by_check[findings[i]["check"]] += 1
    capped: dict[int, str] = {}
    leads = []
    lead_of: dict[int, int] = {}
    for members in _groups(findings, counted):
        outside = {
            i: by_check[findings[i]["check"]]
            - sum(findings[m]["check"] == findings[i]["check"] for m in members)
            for i in members
        }
        ordered = sorted(
            members,
            key=lambda i: (-findings[i]["contribution"], outside[i], *_key(findings[i])[1:]),
        )
        leads.append(ordered[0])
        lead_of.update(dict.fromkeys(members, ordered[0]))
        capped.update(dict.fromkeys(_cap(findings, ordered), "group"))
    families = defaultdict(list)
    for i in leads:
        families[findings[i]["check"]].append(i)
    for members in families.values():
        ordered = sorted(members, key=lambda i: _key(findings[i]))
        capped.update(dict.fromkeys(_cap(findings, ordered), "family"))
    # A weak finding about the same file or process as a stronger one is part of that
    # behaviour, already held to the group's doubling: it doesn't use up the weak allowance.
    weak = [
        i
        for i in counted
        if findings[i]["ratio"] <= WEAK_RATIO and findings[lead_of[i]]["ratio"] <= WEAK_RATIO
    ]
    together = sum(findings[i]["contribution"] for i in weak)
    if together > WEAK_CEILING:
        scale = WEAK_CEILING / together
        for i in weak:
            findings[i]["contribution"] *= scale
            capped.setdefault(i, "weak")
    return capped


def _groups(findings: list[dict[str, Any]], counted: list[int]) -> list[list[int]]:
    """Counted findings joined by a shared path or process (transitively);
    a finding sharing neither is a group of its own."""
    parent = {i: i for i in counted}

    def root(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    holder: dict[str, int] = {}
    for i in counted:
        if (
            findings[i]["check"] == "pack.detection"
            or (findings[i]["check"], findings[i].get("variant"))
            == ("pam.changes", "official_update")
            or findings[i].get("variant") in ("package_update", "package_new")
        ):
            # A pack's finding, or the one finding for an update's PAM modules
            # (#189) or config files (#250), can name many paths: it mustn't join
            # core findings about them into one group (and cut them).
            continue
        for entity in findings[i].get("entities") or []:
            if entity.startswith(GROUPING_ENTITIES):
                if entity in holder:
                    parent[root(i)] = root(holder[entity])
                else:
                    holder[entity] = i
    groups = defaultdict(list)
    for i in counted:
        groups[root(i)].append(i)
    return list(groups.values())


def _cap(findings: list[dict[str, Any]], ordered: list[int]) -> list[int]:
    """Let the rest of `ordered` (strongest first) add at most EXTRA beyond
    the first, scaled down evenly. Returns the ones it cut."""
    rest = ordered[1:]
    extra = sum(findings[i]["contribution"] for i in rest)
    if extra <= EXTRA:
        return []
    scale = EXTRA / extra
    for i in rest:
        findings[i]["contribution"] *= scale
    return rest


def percent(probability: float) -> str:
    """A probability as people read it, never rounded up across a band's
    edge (0.4999 is 49%, Elevated, not 50%), and small priors not shown as
    0%."""
    if probability >= 0.01:
        return f"{math.floor(probability * 100)}%"
    if probability >= 0.001:
        return f"{math.floor(probability * 1000) / 10:g}%"
    return "<0.1%"


def _rating(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Hygiene and exposure, rated apart from the probability: the highest
    band among them, and how many of each."""
    order = list(BAND_RATIOS)
    counts: dict[str, dict[str, int]] = {}
    worst = None
    for finding in findings:
        category = finding["category"]
        if category == COMPROMISE or finding.get("suppressed_by"):
            continue
        band = finding["band"]
        counts.setdefault(category, {}).setdefault(band, 0)
        counts[category][band] += 1
        if band != "info" and (worst is None or order.index(band) < order.index(worst)):
            worst = band
    return {"band": worst or "none", "counts": counts}
