"""What the fleet means, in words for someone who has never read a log. The tool's own
results stay exact in checker.fleet; this says them plainly and says what to do.

The rule that matters: green has to be earned. A server reads "no strong signs" only if
its score is Low and nothing in `_cautions` has anything to say. Anything new the fleet
learns to report belongs there, not in a note beside a reassuring result."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, unquote, urlsplit

from checker import attack, family
from checker.fleet import UNREADABLE, FleetHost, serious, sort_key
from checker.report import OLDER_CHECKS, visible
from checker.schedule import SERIOUS
from checker.scoring import BAND_PHRASES
from checker.web.finding_words import BAND_WORDS, SECTIONS, gap_words, words_for

# How worrying each band is, for colour and for what the page leads with.
VERDICTS = {
    "Critical": ("critical", BAND_PHRASES["Critical"], "Act on this now."),
    "High": ("high", BAND_PHRASES["High"], "Look into this today."),
    "Elevated": ("elevated", BAND_PHRASES["Elevated"], "Look into this soon."),
    "Low": ("low", BAND_PHRASES["Low"], ""),
}
NOT_ANALYSED = {
    "not_analysed": ("Nothing to go on yet", "Its results haven't been worked out: run a check."),
    "no_evidence": ("Nothing to go on yet", "Run its first check."),
    "collections_failed": (
        "Nothing to go on yet",
        "Every check has failed so far: find out why it can't reach this server.",
    ),
    "purged": ("Nothing known now", "Its old results were deleted: run a fresh check."),
}
# A band's filter and count use its one name unshortened (decision 3, John, 2026-12-12).
TONE_NAMES = {
    "critical": BAND_PHRASES["Critical"],
    "high": BAND_PHRASES["High"],
    "unknown": "Need a closer look",
    "elevated": BAND_PHRASES["Elevated"],
    "low": BAND_PHRASES["Low"],
    "removed": "No longer checked",
}
# A band's name is a name, the same for one server or ten; only "Need a closer look" is a verb.
ONE_NAMES = {"unknown": "Needs a closer look"}


def count_name(tone: str, n: int) -> str:
    """What a count of n servers with this result is labelled."""
    return ONE_NAMES.get(tone, TONE_NAMES[tone]) if n == 1 else TONE_NAMES[tone]


MAX_CHANGES_SHOWN = 3
FRESH_CHECK = "Run a fresh check."
# What the band at the top of the Servers page says above the headline, by its tone.
BAND_TAGS = {
    "critical": "Act on this now",
    "high": "Act on this now",
    "elevated": "Look into this soon",
    "unknown": "Find out why",
}
ASK_WHY = "Ask whoever runs this server why."
SETTINGS_CHANGED = "Settings have changed since this result, so it may change at the next check."
NEW_THREAT = (
    "The threat updates, or which ones apply here, have changed since this result, so it may be"
    " out of date."
)
LOGS_MISSING = " Logs can go missing when someone covers their tracks."

# The tool's reasons for doubt, by how they start: what a reader should hear, and whether
# time alone can explain it (a fresh check may clear it, and a result "may have changed").
DOUBTS = (
    ("its last collection was", "The last check didn't finish.", True),
    ("this collection was", "The last check only saw part of this server.", True),
    ("a newer collection", "A newer check hasn't been worked out yet.", True),
    ("collected more than", "This server hasn't been checked recently.", True),
    ("checks that couldn't run", "Some of the checks couldn't run.", False),
    ("it can see less than before", "The check can see less of this server than before.", False),
    ("part of this server", "Part of this server couldn't be read.", False),
    ("no authentication log events", f"No record of logins can be seen.{LOGS_MISSING}", False),
    ("no system journal events", f"The system's own log can't be seen.{LOGS_MISSING}", False),
    ("the whitelist", SETTINGS_CHANGED, True),
    ("a whitelist rule", SETTINGS_CHANGED, True),
    ("its whitelist", "Its list of accepted activity can't be read.", False),
    ("the threat packs", NEW_THREAT, True),
    ("the host's starting", SETTINGS_CHANGED, True),
    ("part of its analysis", "Part of this result couldn't be worked out.", False),
)
EXPOSURE_WORDS = {
    "fixed": "Was open to a known threat while it was active, and is fixed now: {}.",
    "can't judge": "May be open to a known threat, and the check can't tell: {}.",
    "vulnerable": "Open to a known threat now: {}.",
}
_BAND_MOVE = re.compile(r"(Low|Elevated|High|Critical) to (Low|Elevated|High|Critical)\b")
_NEW = re.compile(r"new \w+: ")
_NOW = re.compile(r"now \w+ \(was \w+\): ")


@dataclass(frozen=True)
class Row:
    """One server, as the page shows it."""

    host: FleetHost
    tone: str
    verdict: str
    action: str
    notes: tuple[str, ...]
    changes: tuple[str, ...]
    exposures: tuple[str, ...]
    checked: str
    # U.4 (John, 2026-12-12): an old or partial check, said under the verdict and in the
    # estimate's panel. Old is past the stale_after_days setting, as "collected more than" says.
    flags: tuple[str, ...] = ()
    old: bool = False
    coverage: str = ""  # "Partial check: 2 things couldn't be checked", "1 thing couldn't be ..."
    partial: bool = False  # the tool's own judgment: the check saw only part of this server


@dataclass(frozen=True)
class _Caution:
    """Something that keeps a Low result from being green: what to call the server then
    (the first caution found wins), and what to do."""

    verdict: str
    action: str


def _doubt(doubt: str) -> tuple[str, bool]:
    for start, words, by_time in DOUBTS:
        if doubt.startswith(start):
            if start == "it can see less than before" and re.search("log|journal", doubt):
                words += LOGS_MISSING  # only where it is logs that went missing
            return words, by_time
    return doubt, False


def plain_doubt(doubt: str) -> str:
    return _doubt(doubt)[0]


def ago(moment: str | None, now: datetime) -> str:
    if not moment:
        return ""
    try:
        seconds = (now - datetime.fromisoformat(moment)).total_seconds()
    except (TypeError, ValueError):
        return ""
    if seconds < -3600:
        return ""  # a date in the future says nothing about when it was checked
    if seconds < 3600:
        return "Checked within the last hour"
    if seconds < 86400:
        hours = int(seconds // 3600)
        return f"Checked {hours} hour{'s' if hours != 1 else ''} ago"
    days = int(seconds // 86400)
    return f"Checked {days} day{'s' if days != 1 else ''} ago"


def _change(line: str, host: str) -> str | None:
    """A line of alerts() for the list of what's new, or None if it is said elsewhere on
    the row: the move between bands, or an exposure to a threat."""
    what = line.removeprefix(f"{host}: ")
    if _BAND_MOVE.match(what) or what.startswith("exposed to threat pack "):
        return None
    if what.startswith("check ") and what.endswith(" failed"):
        return None  # "some of the checks couldn't run" says it
    if found := _NEW.match(what):
        return what[found.end() :]
    if found := _NOW.match(what):
        return f"{what[found.end() :]} (now more serious)"
    return what.removeprefix("newly weighed by a threat pack: ")


def _cautions(host: FleetHost) -> tuple[list[_Caution], list[str]]:
    """Everything that keeps this server from reading as fine, most telling first, and
    the notes that say why. A High or Critical server shows the notes too."""
    cautions: list[_Caution] = []
    notes: list[str] = []
    exposed = host.exposed
    if "vulnerable" in exposed.values():
        cautions.append(_Caution("Open to a known threat", "Update this server."))
    if "can't judge" in exposed.values():
        cautions.append(
            _Caution(
                "May be open to a known threat",
                "Ask whoever runs this server which version it runs.",
            )
        )
    if host.stale_code:
        cautions.append(
            _Caution(
                "Still running code from before a fix",
                "Restart its services, unless a break-in is suspected: then get advice first.",
            )
        )
        notes.append(
            "A fix is installed, but something on this server is still running the old code."
        )
    if host.unjudged:
        notes.append(
            f"The check couldn't tell whether this server is open to: {', '.join(host.unjudged)}."
        )
        cautions.append(_Caution("Can't tell if it's open to a known threat", FRESH_CHECK))
    if serious(host) or host.hygiene in SERIOUS:
        count = serious(host)
        words = f"{count} serious problem{'s' if count != 1 else ''} found." if count else ""
        notes.append(words or "Serious weaknesses found.")
        cautions.append(
            _Caution(
                "Serious problems found, even though the estimate is low", "Look into this soon."
            )
        )
    if host.threat_signs:
        cautions.append(_Caution("A sign of a known threat was found", "Look into this today."))
    worse = ("Elevated", "High", "Critical")
    earlier = host.band_before in worse or host.rescored_from in worse
    if earlier or host.not_seen or host.suppressed or host.resolved:
        cautions.append(
            _Caution("No strong signs now, but there were last time", "Find out what changed.")
        )
    if host.rescored_from:
        notes.append(_said("This same check first showed", host.rescored_from))
    elif host.band_before and host.band_before != host.band:
        notes.append(_said("The check before showed", host.band_before))
    if host.not_seen:
        notes.append(
            f"{_warnings(host.not_seen)} from before weren't seen this time, which doesn't mean"
            " they've gone."
        )
    if host.suppressed:
        notes.append(f"{_warnings(host.suppressed)} now hidden by your list of accepted activity.")
    if host.resolved:
        notes.append(
            f"{_warnings(host.resolved)} from before no longer found. Someone removing what they"
            " left behind looks the same, so find out what changed."
        )
    if host.before_unreadable:
        notes.append("The result before this one can't be read, so changes can't be shown.")
        cautions.append(_Caution("No strong signs, but its history can't be read", ASK_WHY))
    blind = [d for d in host.doubts if d.startswith(("no authentication", "no system journal"))]
    if blind:
        cautions.append(_Caution("The check can't see this server's logs", ASK_WHY))
    for doubt in host.doubts:
        words, by_time = _doubt(doubt)
        notes.append(words)
        if doubt.startswith("the threat packs"):
            cautions.append(_Caution("Not checked against the current threat updates", FRESH_CHECK))
        elif by_time:
            cautions.append(_Caution("No strong signs, but don't rely on this yet", FRESH_CHECK))
        else:
            cautions.append(_Caution("No strong signs, but don't rely on this yet", ASK_WHY))
    return cautions, list(dict.fromkeys(notes))


def _said(start: str, band: object) -> str:
    verdict = VERDICTS.get(band) if isinstance(band, str) else None
    return f"{start}: {(verdict[1] if verdict else 'no score').lower()}."


def _warnings(n: int) -> str:
    return f"{n} serious warning{'s' if n != 1 else ''}"


def _only_by_time(host: FleetHost) -> bool:
    return bool(host.doubts) and all(_doubt(d)[1] for d in host.doubts)


def _only_upper_limit(host: FleetHost, pack: str) -> bool:
    """When the fix arrived is only a latest time, so "it was open" can't be claimed: there's
    no package history, part of it couldn't be read, so a first install looks like a fix, or the
    fix came before it starts."""
    exact = (host.pack_records.get(pack) or {}).get("fix_time_exact", True)
    return not exact or host.package_history_incomplete


def _exposure_words(host: FleetHost, pack: str, how: str) -> str:
    if how != "fixed":
        return EXPOSURE_WORDS[how].format(pack)
    start = "May have been open" if _only_upper_limit(host, pack) else "Was open"
    # While old code still runs, "fixed" isn't the whole story: a note above says so.
    end = "has a fix installed" if host.stale_code else "is fixed now"
    return f"{start} to a known threat while it was active, and {end}: {pack}."


# Doubts a server earns just by no longer being checked: not a reason to keep it in sight once
# it's removed. A failed, partial or unanalysed collection is not among them.
_OUT_OF_DATE = (
    "collected more than",
    "the threat packs",
    "the whitelist",
    "a whitelist rule",
    "the host's starting",
)
_OUT_OF_DATE_CAUTIONS = {
    ("No strong signs, but don't rely on this yet", FRESH_CHECK),
    ("Not checked against the current threat updates", FRESH_CHECK),
}


def _nothing_worrying(host: FleetHost, tone: str, cautions: list[_Caution]) -> bool:
    """Whether a removed server can go under "No longer checked", out of the list's sight: only
    when its last result showed no strong signs and nothing else worrying, or there was never
    anything to judge. A stopped analysis, failed checks, unseen logs or any other doubt stays in
    sight (U.3-2 review, 2026-12-12)."""
    if host.state in ("no_evidence", "purged"):
        return True
    if host.state != "analysed" or host.band != "Low" or tone not in ("low", "unknown"):
        return False
    if host.probability is None or host.last_failed:
        return False
    return all(d.startswith(_OUT_OF_DATE) for d in host.doubts) and all(
        (c.verdict, c.action) in _OUT_OF_DATE_CAUTIONS for c in cautions
    )


OLD_CHECK = "This server hasn't been checked recently."
PARTIAL_CHECK = "Part of this server couldn't be checked."


# The tool's own doubts that say a check saw only part of the server: a collection that didn't
# complete, or part of what it reads that couldn't be read. Routine gaps, such as a log cut short
# or no list of boots, aren't a partial check: they stay a quiet note.
PARTIAL_DOUBTS = ("this collection was", "part of this server")
PARTIAL_NOTES = {words for start, words, _ in DOUBTS if start in PARTIAL_DOUBTS}


def _coverage(host: FleetHost, partial: bool) -> str:
    """What the estimate's panel says about how much of the server the check saw."""
    things = f"{host.gaps} thing{'s' if host.gaps != 1 else ''} couldn't be checked"
    if partial:
        return f"Partial check: {things}" if host.gaps else "Partial check"
    return things if host.gaps else ""


def _row(host: FleetHost, now: datetime) -> Row:
    cautions, notes = _cautions(host)
    if host.state == "unreadable":
        tone, verdict = "critical", "This result can't be read"
        action = "Find out why before trusting anything about this server."
        why = UNREADABLE.get(host.unreadable_why or "internal", UNREADABLE["internal"])
        notes.insert(0, f"{why[0].upper()}{why[1:]}.")
        if host.last_readable_band:
            notes.append(
                _said("The last result that could be read showed", host.last_readable_band)
            )
    elif host.state == "analysis_stopped":
        # Its own status, with no band (D5; John, 2026-12-06).
        tone, verdict = "unknown", "Its analysis was stopped"
        action = (
            "Someone in control of this server can make a collection take this long."
            " Check this server."
        )
        notes.insert(
            0,
            f"The analysis of its latest collection was stopped after"
            f" {host.stopped_after or 'its time limit'}.",
        )
        if host.last_readable_band:
            notes.append(_said("Its result before that showed", host.last_readable_band))
    elif host.state != "analysed":
        tone = "unknown"
        verdict, action = NOT_ANALYSED.get(host.state, ("Nothing to go on yet", FRESH_CHECK))
    else:
        tone, verdict, action = VERDICTS.get(host.band, ("unknown", "No score", FRESH_CHECK))
        if tone == "low" and cautions:
            tone, verdict, action = "unknown", cautions[0].verdict, cautions[0].action
        elif tone in ("critical", "high", "elevated") and _only_by_time(host):
            action = f"{action} This result may have changed since."
        if host.probability is None and tone == "low":
            tone, verdict, action = "unknown", "No score", FRESH_CHECK
    if host.removed:
        notes.append("No longer on your list of servers, so it isn't being checked.")
        if _nothing_worrying(host, tone, cautions):
            tone, action = "removed", "Remove its stored results if you don't need them."
            verdict = "No longer being checked"
    if host.last_failed and host.state != "collections_failed":
        notes.append("The last check didn't finish.")
    analysed = host.state == "analysed"
    old = analysed and any(d.startswith("collected more than") for d in host.doubts)
    partial = analysed and any(d.startswith(PARTIAL_DOUBTS) for d in host.doubts)
    coverage = _coverage(host, partial) if analysed else ""
    # Said once, under the verdict: not again among the notes.
    flags = tuple(f for f, on in ((OLD_CHECK, old), (PARTIAL_CHECK, partial)) if on)
    notes = [n for n in notes if n not in flags and not (partial and n in PARTIAL_NOTES)]
    if host.gaps and analysed and not partial:
        notes.append(f"{coverage} on this server.")
    if host.first and host.state == "analysed":
        notes.append("This is its first check, so changes will show from the next one.")
    if OLDER_CHECKS in host.out_of_date:
        notes.append("Worked out by an older version of this tool.")
    changes = list(dict.fromkeys(c for c in (_change(x, host.host) for x in host.changes) if c))
    # The list of servers is for deciding where to look: the server's own page has the rest.
    if len(changes) > MAX_CHANGES_SHOWN:
        more = len(changes) - MAX_CHANGES_SHOWN
        changes = [*changes[:MAX_CHANGES_SHOWN], f"and {more} more on this server's page"]
    changes = tuple(changes)
    exposures = tuple(
        _exposure_words(host, pack, how)
        for pack, how in sorted(host.exposed.items())
        if how in EXPOSURE_WORDS
    )
    return Row(
        host,
        tone,
        verdict,
        action,
        tuple(dict.fromkeys(notes)),
        changes,
        exposures,
        ago(host.collected_at, now),
        flags,
        old,
        coverage,
        partial,
    )


def row(host: FleetHost, now: datetime | None = None) -> Row:
    """One server's row. Odd stored data makes it loud, and never takes the page down."""
    now = now or datetime.now(UTC)
    try:
        return _row(host, now)
    except Exception:  # noqa: BLE001 - one host's data mustn't hide the rest of the fleet
        return _row(
            FleetHost(host.host, state="unreadable", unreadable_why="internal"),
            now,
        )


def headline(rows: list[Row]) -> tuple[str, str]:
    """The answer the page opens with, from the most worrying thing on it, and its tone.
    Servers no longer on the list count only if they're alarming: they aren't "yours"
    to reassure about. A headline has no full stop, even as a sentence (John, 2026-11-03)."""
    current = [r for r in rows if r.tone != "removed"]
    total = len(current)
    if not total:
        return ("No servers being checked" if rows else "No servers yet"), "unknown"

    def count(*tones: str) -> int:
        return sum(1 for r in current if r.tone in tones)

    def of(n: int) -> str:
        return "Your server" if total == 1 else f"{n} of your {total} servers"

    def verb(n: int, one: str, many: str) -> str:
        return one if n == 1 or total == 1 else many

    urgent = count("critical", "high")
    if urgent:
        return f"{of(urgent)} {verb(urgent, 'needs', 'need')} attention now", "critical"
    unknown = count("unknown")
    if unknown:
        return f"{of(unknown)} {verb(unknown, 'needs', 'need')} a closer look", "unknown"
    elevated = count("elevated")
    if elevated:
        return f"{of(elevated)} {verb(elevated, 'has', 'have')} some warning signs", "elevated"
    where = "your server" if total == 1 else f"your {total} servers"
    return f"No strong signs of a break-in on {where}", "low"


def rows_for(hosts: list[FleetHost], now: datetime | None = None) -> list[Row]:
    return [row(h, now) for h in sorted(hosts, key=sort_key)]


def host_details(assessment: dict | None) -> dict:
    """A host page's findings in plain words, most serious first and split as the report
    splits them. Odd stored data leaves things out of the sections, never the page down."""
    empty = {"sections": [], "suppressed": [], "gaps": [], "reach": None, "caveat": None}
    if not isinstance(assessment, dict):
        return empty
    try:
        return _host_details(assessment)
    except Exception:  # noqa: BLE001 - as for a row: the verdict above still shows
        return {**empty, "caveat": "Part of this result couldn't be worked out."}


def _host_details(assessment: dict) -> dict:
    links = _links(assessment)
    findings = assessment.get("findings")
    findings = (
        _numbered([f if isinstance(f, dict) else {} for f in findings])
        if isinstance(findings, list)
        else []
    )
    findings = [f for f in findings if len(f) > 1]
    in_effect = [f for f in findings if not f.get("suppressed_by")]
    hidden = [{**_finding(f), **_hidden_by(f)} for f in findings if f.get("suppressed_by")]
    # Anything in a category not known here still shows, under its own heading.
    titles = [*SECTIONS.items(), (None, "Other findings")]
    sections = []
    for category, title in titles:
        here = [
            f
            for f in in_effect
            if (f.get("category") == category if category else f.get("category") not in SECTIONS)
        ]
        # A threat pack raising one means it's no longer for information only.
        folded = [
            _finding(f) for f in here if f.get("band") == "info" and not f.get("raised_by_pack")
        ]
        shown = [_finding(f) for f in here if f.get("band") != "info" or f.get("raised_by_pack")]
        shown.sort(key=lambda f: (not f["raised_by"], _BAND_ORDER.get(f["band_class"], 9)))
        if shown or folded:
            sections.append(
                {
                    "key": SECTION_KEYS.get(category, "other"),
                    "title": title,
                    "findings": shown,
                    "cards": _cards(shown, links),
                    "minor": folded,
                }
            )
    # A link goes only to a finding with a card of its own; hidden and folded ones have none.
    # A chain whose other steps aren't on a card (a login in the logs, or a hidden finding)
    # still says the finding is part of it, with nothing to link to.
    carded = {r["number"] for s in sections for c in s["cards"] for r in c["rows"]}
    for section in sections:
        for card in section["cards"]:
            for row in card["rows"]:
                kept = [{**x, "with": [n for n in x["with"] if n in carded]} for x in row["links"]]
                shown = []
                for x in kept:  # once each, also when filtering left two the same
                    if (x["with"] or x["title"]) and x not in shown:
                        shown.append(x)
                row["links"] = shown
    coverage = assessment.get("coverage")
    coverage = coverage if isinstance(coverage, dict) else {}
    gaps = coverage.get("gaps")
    if not any(section["findings"] for section in sections):
        caveat = "No warnings on this check. That doesn't prove nothing happened."
        if hidden:
            caveat = f"No warnings in effect: {len(hidden)} hidden by your list, below."
    else:
        caveat = None
    return {
        "sections": sections,
        "suppressed": hidden,
        "gaps": list(dict.fromkeys(gap_words(g) for g in gaps)) if isinstance(gaps, list) else [],
        # Every package nothing signed backs, by name and version (decision 3): the gap names only
        # as many as fit in a line.
        "foreign": [
            f"{family.plain(str(p.get('package')))} {family.plain(str(p.get('version') or '?'))}"
            for p in (coverage.get("foreign_packages") or [])
            if isinstance(p, dict)
        ]
        if isinstance(coverage.get("foreign_packages"), list)
        else [],
        "reach": _log_reach(coverage.get("log_reach")),
        "caveat": caveat,
        "older_ssh": assessment.get("only_older_key_exchange") is True,
    }


_BAND_ORDER = {band: n for n, band in enumerate(BAND_WORDS)}

# A section's name in a filter's query string.
SECTION_KEYS = {"compromise indicator": "signs", "exposure": "threats", "hygiene": "weak-spots"}
# Filters show once a server has more findings than this (U.5: "more than about 15").
FILTER_ABOVE = 15
# A "some time between" list in the order of events folds past this many (John, 2026-12-12).
FOLD_BETWEEN_ABOVE = 5
# The overview list shows from this many findings: below it, the cards are the overview.
OVERVIEW_FROM = 4


def narrowed(details: dict, query) -> dict:
    """A server page's findings with the overview list at their top and, past FILTER_ABOVE,
    the filters (U.5-3): by rating, by section and to the new ones, from the query string.
    Anything in it that isn't an offered choice is left out; choices that together match
    nothing are said to. A card keeps its rows that pass; a section with none goes while it's
    filtered, and so does its list of findings only for information. `all_sections` keeps
    them all, for the counts of the whole server."""
    rows = [r for s in details["sections"] for c in s["cards"] for r in c["rows"]]
    choices = {
        "severity": [
            (b, words) for b, words in BAND_WORDS.items() if any(r["band_class"] == b for r in rows)
        ],
        "section": [(s["key"], s["title"]) for s in details["sections"] if s["cards"]],
        "new": any(r["new"] for r in rows),
    }
    offered = len(rows) > FILTER_ABOVE
    severity = query.get("severity") if offered else None
    severity = severity if severity in dict(choices["severity"]) else None
    section = query.get("section") if offered else None
    section = section if section in dict(choices["section"]) else None
    new = offered and choices["new"] and query.get("new") == "1"
    narrowing = bool(severity or section or new)

    def passes(key: str, row: dict) -> bool:
        return (
            (not severity or row["band_class"] == severity)
            and (not section or key == section)
            and (not new or row["new"])
        )

    sections = []
    for s in details["sections"]:
        cards = []
        for card in s["cards"]:
            kept = [r for r in card["rows"] if passes(s["key"], r)]
            if kept:
                # The card's own fields are its first row's: those of the first that passed.
                cards.append(
                    {
                        **card,
                        "rows": kept,
                        "number": kept[0]["number"],
                        "numbers": [r["number"] for r in kept if r.get("number")],
                        "new": any(r["new"] for r in kept),
                    }
                )
        if cards or not narrowing:
            shown = sum(len(c["rows"]) for c in cards)
            minor = [] if narrowing else s["minor"]
            sections.append({**s, "cards": cards, "shown": shown, "minor": minor})
    listed = [r for s in sections for c in s["cards"] for r in c["rows"]]
    return {
        **details,
        "sections": sections,
        "all_sections": details["sections"],
        "overview": listed,
        "overview_shown": len(listed) >= OVERVIEW_FROM,
        "overview_sections": [
            (s["title"], [r for c in s["cards"] for r in c["rows"]]) for s in sections if s["cards"]
        ],
        "shown_numbers": {r["number"] for r in listed if r.get("number")},
        "filters": {
            "offered": offered,
            "choices": choices,
            "severity": severity,
            "section": section,
            "new": new,
            "narrowing": narrowing,
            "total": len(rows),
        },
    }


def _hidden_by(finding: dict) -> dict:
    """The accepted-activity rule hiding a finding, from the organization's own list."""
    by = finding.get("suppressed_by")
    by = by if isinstance(by, dict) else {}
    return {key: by.get(key) for key in ("rule", "layer", "owner", "reason")}


def with_evidence(details: dict, evidence: dict) -> dict:
    """A server page's findings with what each rests on (U.5-2: the evidence page merged in):
    each row's excerpts, found by its F-number, and the page's notes, order of events and
    record of custody. Both come from the same stored analysis, so the numbers match."""
    by_number = {f["number"]: f for f in evidence["findings"] if f.get("number")}

    def rested(row: dict) -> dict:
        found = by_number.get(row.get("number")) or {}
        return {
            **row,
            "excerpts": found.get("excerpts", []),
            "missing": found.get("missing", True),
            "cited": found.get("cited", True),
            "step": evidence["sequence"]["first_step"].get(row.get("number")),
        }

    # New rows, never changed in place: a failure partway leaves `details` as it was.
    sections = [
        {
            **section,
            "cards": [
                {**card, "rows": [rested(row) for row in card["rows"]]} for card in section["cards"]
            ],
        }
        for section in details["sections"]
    ]
    return {
        **details,
        "sections": sections,
        "evidence_notes": evidence["notes"],
        "sequence": evidence["sequence"],
        "bundle": evidence["bundle"],
        "custody": evidence["custody"],
    }


def _links(assessment: dict) -> dict[int, list[dict]]:
    """Each finding's chains, by its F-number: the other findings it's linked with, and what
    the chain says happened. Anything odd in what's stored, or a finding that isn't there, is
    left out: a link never leads nowhere."""
    findings = assessment.get("findings")
    count = len(findings) if isinstance(findings, list) else 0
    score = assessment.get("score")
    chains = score.get("chains") if isinstance(score, dict) else None
    links: dict[int, list[dict]] = {}
    for chain in chains if isinstance(chains, list) else []:
        if not isinstance(chain, dict) or not isinstance(chain.get("findings"), list):
            continue
        numbers = list(
            dict.fromkeys(
                n + 1
                for n in chain["findings"]
                if isinstance(n, int) and not isinstance(n, bool) and 0 <= n < count
            )
        )
        title = chain.get("title")
        said = title.strip() if isinstance(title, str) else ""
        first = said.split()[0] if said else ""
        if said and not any(c.isupper() for c in first[1:]):  # "SSH…", "IPv6…" keep theirs
            said = f"{said[0].lower()}{said[1:]}"
        for number in numbers:
            link = {"with": [n for n in numbers if n != number], "title": said}
            if link not in links.get(number, []):
                links.setdefault(number, []).append(link)
    return links


def _cards(findings: list[dict], links: dict[int, list[dict]]) -> list[dict]:
    """Findings from the same check and variant share one card, as decision 5 has it (John,
    2026-12-12): its explanation, advice and known-threat line once, then a row per finding.
    Ones rated differently or raised by a different threat keep cards of their own, so a card
    never says one rating or threat for a finding that has another."""
    cards: list[dict] = []
    by_key: dict[tuple, dict] = {}
    for finding in findings:
        number = finding.get("number")
        row = {**finding, "links": links.get(number, []) if isinstance(number, int) else []}
        # The words come from the title too (TITLE_FIRST, BY_TITLE), and a threat pack's
        # findings carry its own techniques: a card shares them only when every row would.
        key = (
            finding["check"],
            finding["variant"],
            finding["band_class"],
            finding["meaning"],
            finding["todo"],
            str(finding["raised_by"]),  # stored data: anything, so never a key of its own
            tuple(str(t.get("id")) for t in finding["attack"] or ()),
        )
        if finding["check"] is None or key not in by_key:
            card = {**finding, "rows": [row]}
            cards.append(card)
            if finding["check"] is not None:
                by_key[key] = card
        else:
            by_key[key]["rows"].append(row)
    for card in cards:
        card["new"] = any(r["new"] for r in card["rows"])
        card["numbers"] = [r["number"] for r in card["rows"] if r.get("number")]
    return cards


def _numbered(findings: list[dict]) -> list[dict]:
    """Each finding with its number in the analysis: how the report and the AI advisor name
    them ("F-3"), so a reader can follow one to the other."""
    return [{**f, "number": n} for n, f in enumerate(findings, 1)]


def _finding(finding: dict) -> dict:
    meaning, todo = words_for(finding.get("check"), finding.get("variant"), finding.get("title"))
    band = finding.get("band")
    known = isinstance(band, str) and band in BAND_WORDS
    raised = finding.get("raised_by_pack")
    check, variant = finding.get("check"), finding.get("variant")
    return {
        "check": check if isinstance(check, str) else None,
        "variant": variant if isinstance(variant, str) else None,
        "meaning": meaning,
        "todo": todo,
        "band_class": band if known else "medium",
        "band_words": BAND_WORDS[band] if known else "Worth a look",
        "new": bool(finding.get("new")),
        "title": finding.get("title"),
        "summary": finding.get("summary"),
        "uncertain": finding.get("uncertain"),
        "raised_by": raised,
        "number": finding.get("number"),
        "lowered": bool(finding.get("maintenance")),
        "attack": attack.shown(finding.get("attack")),
    }


def _log_reach(reach: object) -> str | None:
    """How far back the login logs go, said plainly: the shorter it is, the more it matters.
    The dates come from the logs themselves, so this says what they show, nothing more."""
    if not isinstance(reach, dict):
        return None
    days = [
        r.get("days")
        for name, r in reach.items()
        if name in ("auth_log", "auth_journal") and isinstance(r, dict)
    ]
    days = [d for d in days if isinstance(d, (int, float)) and not isinstance(d, bool)]
    days = [d for d in days if math.isfinite(d)]
    if not days:
        return None
    furthest = max(days)
    if furthest < 1:
        return (
            "Its login logs go back less than a day, so anything earlier can't be seen."
            " Logs this short can mean they were cleared."
        )
    return f"Its login logs go back {int(furthest)} days. Anything earlier can't be seen."


STEPS_PAGE = 100  # steps of the order of events on one page


def sequence_of(
    listed: list[dict], events: list, assessment: dict, also: list[dict] = (), page: int = 1
) -> dict:
    """What happened, in order (U.5b): each logged event behind a finding as a step, to the
    second or finer, with the time since the step before, its log, and the findings it led
    to; the threat packs' windows as marks among them. `listed` are the findings with a card,
    which a step links to; `also` are the "For information" ones, whose events are steps too
    but with no card to link to (John, 2026-12-12). A step's anchor is its event's place in
    this check's parse, so it stays put. Steps are grouped by day (UTC). Past
    STEPS_PAGE steps they are in pages, and `page` is the one given (the nearest there is), so
    none is left out: log lines with forged times could otherwise push an attack's own steps
    into a part not shown (John, 2026-12-25). `first_step` says which page each is on.

    A finding about a state has no time of its own: one resting on a change goes in as "some
    time between" the two checks it fell between (U.5b-2): the last check and this one when it
    was certainly made since the last (`since_previous`), the baseline's and this one
    otherwise, placed at the earlier. A step whose finding is part of a pattern says so."""
    from checker.report import MAX_MARKED, _brief, exposure_marks

    steps: dict[int, dict] = {}
    carded = [(f, True) for f in listed] + [(f, False) for f in also]
    for finding, linked in carded:
        about = _finding(finding)
        led_to = {"number": about["number"], "band_words": about["band_words"]}
        led_to.update(title=about["title"], linked=linked)
        for index in _event_refs(finding):
            if isinstance(index, bool) or not 0 <= index < len(events):
                continue
            event = events[index]
            moment = _moment(event.corrected)
            if moment is None:
                continue
            # Shown as fine as the log itself: the clock correction is measured to the
            # microsecond, so a whole-second line's corrected time is shown rounded back to the
            # second. The order still follows the unrounded times, so rounding never reverses
            # it (a stored time keeps no trailing zeros, so a finer line at .000 looks whole).
            logged = _moment(getattr(event, "time", None))
            precise = logged is not None and logged.microsecond != 0
            shown = moment
            if not precise:
                try:
                    shown = (moment + timedelta(microseconds=500_000)).replace(microsecond=0)
                except (OverflowError, ValueError):
                    continue  # a time at the calendar's end loses only its own step
            step = steps.setdefault(
                index,
                {
                    "kind": "step",
                    "anchor": f"E-{index}",
                    "index": index,
                    "precise": precise,
                    "moment": moment,
                    "shown": shown,
                    "when": shown.isoformat(),
                    "source": visible(event.source, 80),
                    "text": visible(event.line, 200) if event.line else _brief(event.fields, 200),
                    "findings": [],
                },
            )
            if led_to not in step["findings"]:
                step["findings"].append(led_to)
    stepped = {f["number"] for s in steps.values() for f in s["findings"]}
    between = _between(carded, stepped, assessment)
    # A step's findings share one log line, so its patterns are the step's; a between item's
    # findings are unrelated, so each carries its own.
    links = _links(assessment)
    for item in steps.values():
        item["patterns"] = _patterns(item["findings"], links)
    for item in between:
        item["patterns"] = []
        for led_to in item["findings"]:
            led_to["patterns"] = _patterns([led_to], links)
    # Lines logged in the same second keep the log's own order.
    ordered = sorted(steps.values(), key=lambda s: (s["moment"], s["index"]))
    count = len(ordered)
    # A step tied to a finding with a card, on whichever page.
    leads = any(f["linked"] for s in ordered for f in s["findings"])
    marks = []
    windows = []
    exposures = assessment.get("exposures") if isinstance(assessment, dict) else None
    for exposure in (exposures if isinstance(exposures, list) else [])[:MAX_MARKED]:
        try:
            windows.extend(exposure_marks({"exposures": [exposure]}))
        except Exception:  # noqa: BLE001, S112 - an odd stored window loses only itself
            continue
    for mark in windows:
        moment = _moment(mark.get("when"))
        if moment is not None:
            marks.append(
                {
                    "kind": "mark",
                    "moment": moment,
                    "when": moment.isoformat(),
                    "clock": _clock(moment),
                    "text": mark["text"],
                }
            )
    # Seen at this check goes last outright: the check's time is when it started, and lines
    # logged while it ran, or a threat's window closing later, still come before it.
    items = sorted([*ordered, *marks, *between], key=lambda s: (s.get("seen", False), s["moment"]))
    before = None
    for item in items:
        if item["kind"] == "step":
            item["clock"] = _clock(item["shown"])
            if before is not None:
                if item["precise"] and before["precise"]:
                    item["gap"] = _gap((item["moment"] - before["moment"]).total_seconds())
                else:
                    # From the seconds the two clocks show, so the gap never contradicts them.
                    # Never below nothing: a whole-second line rounded up can show a second
                    # past a finer line that came just after it.
                    shown = item["shown"].replace(microsecond=0)
                    seconds = (shown - before["shown"].replace(microsecond=0)).total_seconds()
                    item["gap"] = _gap(max(seconds, 0), precise=False)
            before = item
    # A page is STEPS_PAGE steps and what falls among them; what's after the last step is on the
    # last page.
    pages = max(1, math.ceil(count / STEPS_PAGE))
    page = min(max(page, 1), pages)
    steps_before = 0
    for item in items:
        item["page"] = min(steps_before // STEPS_PAGE + 1, pages)
        steps_before += item["kind"] == "step"
    # Under the day its shown time falls on (a rounded 23:59:59.6 is the next day's 00:00:00),
    # and never back to a day already passed.
    # Seen at this check has a heading of its own, after the days: the check can run past
    # midnight, so the last day's heading may not be its date.
    days: list[dict] = []
    day = None
    for item in items:
        its_day = item.get("shown", item["moment"]).date()
        day = its_day if day is None or its_day > day else day  # over every page
        if item["page"] != page:
            continue
        if item.get("seen"):
            days.append({"day": its_day, "date": "", "heading": "At this check", "items": [item]})
            continue
        if not days or day > days[-1]["day"]:
            date = day.strftime("%-d %b %Y")
            days.append({"day": day, "date": date, "heading": f"{date}, UTC", "items": []})
        days[-1]["items"].append(item)
    first_step: dict[int, str] = {}
    for item in items:
        for led_to in item.get("findings", []):
            if led_to["linked"]:
                # The address after the page's, for "See F-n in order": a finding between two
                # checks lands on its own line, and a folded list is asked to open, so no
                # browser needs to open it by itself.
                asked = [f"page={item['page']}"] if item["page"] > 1 else []
                where = f"#{item['anchor']}"
                if item["kind"] == "between":
                    asked += [f"open={item['anchor']}"] if item["folded"] else []
                    where = f"#{item['anchor']}-F-{led_to['number']}"
                where = f"?{'&'.join(asked)}{where}" if asked else where
                first_step.setdefault(led_to["number"], where)
    return {
        "days": days,
        "count": count,
        "page": page,
        "pages": pages,
        "first": (page - 1) * STEPS_PAGE + 1,  # the steps on this page, counted from 1
        "last": min(page * STEPS_PAGE, count),
        "first_step": first_step,
        "leads": leads,
        "between": any(not item["seen"] for item in between),
        "seen": any(item["seen"] for item in between),
    }


def _patterns(findings: list[dict], links: dict[int, list[dict]]) -> list[str]:
    """The patterns these findings are part of, by title, each once; an untitled one only
    when there is no titled one to say it."""
    titles = list(
        dict.fromkeys(link["title"] for f in findings for link in links.get(f["number"], []))
    )
    return [t for t in titles if t] or titles


def _between(carded: list[tuple[dict, bool]], stepped: set, assessment: dict) -> list[dict]:
    """The findings with no step of their own (sequence_of): one resting on a change, by the
    two checks it fell between; any other, such as a state seen only now, as seen at this
    check, with no earlier time known (John, 2026-12-12), so every finding is somewhere in
    the order. The checks' times are the controller's own (`span`), so they need no
    correction."""
    span = assessment.get("span") if isinstance(assessment, dict) else None
    span = span if isinstance(span, dict) else {}
    collected = _moment(span.get("collected"))
    if collected is None:
        return []
    kinds = {
        "since-previous": (_moment(span.get("previous")), "the last check"),
        "since-baseline": (_moment(span.get("baseline")), "the baseline check"),
    }
    found: dict[str, dict] = {}
    for finding, linked in carded:
        about = _finding(finding)
        evidence = finding.get("evidence")
        changes = (
            [e for e in evidence if isinstance(e, dict) and "change" in e]
            if (isinstance(evidence, list))
            else []
        )
        # One resting on log lines that can't be placed is left to the page's note on them.
        if about["number"] in stepped or _event_refs(finding):
            continue
        led_to = {"number": about["number"], "band_words": about["band_words"]}
        led_to.update(title=about["title"], linked=linked)
        # One that may rest on a wrong comparison (`uncertain`) may predate the baseline, so
        # it gets no window, as the whitelist's span leaves it out (whitelist.py).
        since, start, named = "seen-now", collected, "this check"
        if changes and not finding.get("uncertain"):
            since = "since-previous" if finding.get("since_previous") is True else "since-baseline"
            start, named = kinds[since]
            last = start
            if since == "since-previous" and (
                last is None or last == kinds["since-baseline"][0] or last >= collected
            ):
                # No last check, the last was the baseline (one item), or an odd one: a change
                # since the last check is a change since the baseline too.
                since = "since-baseline"
                start, named = kinds[since]
            if start is None or start >= collected:
                since, start, named = "seen-now", collected, "this check"
        item = found.setdefault(
            since,
            {
                "kind": "between",
                "seen": since == "seen-now",
                "anchor": since,
                "moment": start,
                "shown": start,
                "from": named,
                "start": when(start.isoformat()),
                "end": when(collected.isoformat()),
                "findings": [],
            },
        )
        if led_to not in item["findings"]:
            item["findings"].append(led_to)
    for item in found.values():
        item["folded"] = len(item["findings"]) > FOLD_BETWEEN_ABOVE
    return list(found.values())


def _logged_at(value: object) -> str:
    """An excerpt's time for its header (U.6), as the page says times, to the second: the
    report gives the corrected time, in UTC, cut to the second. Anything else as it is."""
    said = str(value) if value else ""
    # A time on the server's own clock, when its offset couldn't be measured (report.py).
    own = said.endswith(" (host clock)")
    try:
        moment = datetime.fromisoformat(said.removesuffix(" (host clock)")) if said else None
    except (ValueError, OverflowError):
        return said
    if moment is None:
        return ""
    if moment.tzinfo is not None:
        moment = moment.astimezone(UTC)
    return moment.strftime("%-d %b %Y, %H:%M:%S") + (" (server's clock)" if own else " UTC")


def _moment(value: object) -> datetime | None:
    """A stored time with its zone, in UTC; None for anything else."""
    try:
        moment = datetime.fromisoformat(str(value)) if value else None
    except (ValueError, OverflowError):
        return None
    if moment is None or moment.tzinfo is None:
        return None
    try:
        return moment.astimezone(UTC)
    except (ValueError, OverflowError):
        return None


def _clock(moment: datetime) -> str:
    """The time of day to the second, and finer where the log gave it (to the millisecond)."""
    fraction = f"{moment.microsecond:06d}"[:3].rstrip("0")
    return moment.strftime("%H:%M:%S") + (f".{fraction}" if fraction else "")


def _gap(seconds: float, precise: bool = True) -> str:
    """The time since the step before, as a person says it, and no finer than the logs:
    `precise` when both lines were logged finer than the second."""
    if precise:
        if round(seconds * 1000) == 0:
            return "At the same moment"
        if round(seconds * 1000) < 1000:
            return f"{round(seconds * 1000)} ms later"
        if round(seconds, 1) < 10:
            return f"{seconds:.1f} s later"
    elif round(seconds) == 0:
        return "In the same second"
    whole = round(seconds)
    if whole < 60:
        return f"{whole} s later"
    if whole < 3600:
        minutes, rest = divmod(whole, 60)
        return f"{minutes} min {rest} s later" if rest else f"{minutes} min later"
    if whole < 86400:
        hours, rest = divmod(whole // 60, 60)
        return f"{hours} h {rest} min later" if rest else f"{hours} h later"
    days, hours = divmod(whole // 3600, 24)
    said = f"{days} day{'' if days == 1 else 's'}"
    return f"{said} {hours} h later" if hours else f"{said} later"


def evidence_details(stored: dict, page: int = 1) -> dict:
    """What a server's findings rest on, for its page. Parts that can't be worked out or
    weren't stored are said to be missing: the rest of the page still shows."""
    from checker.report import current_versions, excerpts
    from checker.snapshot import Snapshot

    nothing = {
        "days": [],
        "count": 0,
        "page": 1,
        "pages": 1,
        "first_step": {},
        "leads": False,
        "between": False,
        "seen": False,
    }
    empty = {"notes": [], "findings": [], "sequence": nothing, "bundle": None, "custody": []}
    assessment = stored.get("assessment")
    if not isinstance(assessment, dict):
        return {
            **empty,
            "notes": ["There's no readable result for this server to show evidence for."],
        }
    row = stored.get("row") or {}
    events = stored.get("events")
    snapshot = stored.get("snapshot")
    baselines = stored.get("baselines") or {}
    notes = []
    if assessment.get("versions") != current_versions():
        # Its evidence points into one parse: another parse's line 12 is a different line.
        events, snapshot, baselines = None, None, {}
        notes.append(
            "This result was worked out by an older version of this tool, so its excerpts and"
            " order of events can't be matched up. The next check shows them."
        )
    elif events is None or snapshot is None:
        notes.append(
            "Some of this check's details aren't stored or can't be read, so some excerpts are"
            " missing. The next check stores them again."
        )
    if any(found is None for found in baselines.values()):
        notes.append(
            'An earlier check these findings compare with is gone or can\'t be read, so "before"'
            " values may show as blank when they weren't."
        )
    findings = assessment.get("findings")
    findings = (
        _numbered([f if isinstance(f, dict) else {} for f in findings])
        if isinstance(findings, list)
        else []
    )
    findings = [f for f in findings if len(f) > 1]
    in_effect = [f for f in findings if not f.get("suppressed_by")]
    listed = [f for f in in_effect if f.get("band") != "info" or f.get("raised_by_pack")]
    listed.sort(
        key=lambda f: _BAND_ORDER.get(f.get("band"), 9) if isinstance(f.get("band"), str) else 9
    )
    # The logs' names, once: worked out for each finding, a busy server's page took seconds.
    sources = {str(visible(source, 80)) for source in {e.source for e in events or []}}
    shown = []
    for finding in listed:
        shown.append(
            _with_excerpts(finding, events or [], snapshot, baselines, excerpts, Snapshot, sources)
        )
    try:
        rest = [f for f in in_effect if f not in listed]
        sequence = sequence_of(listed, events or [], assessment, also=rest, page=page)
    except Exception:  # noqa: BLE001 - as above
        sequence, notes = None, [*notes, "The order of events couldn't be worked out."]
    if sequence is not None and events and any(_event_refs(f) for f in in_effect):
        if not sequence["count"]:
            notes.append(
                "The log lines behind these findings have no usable time, so they can't be put"
                " in order."
            )
    return {
        "notes": notes,
        "findings": shown,
        "sequence": sequence or nothing,
        "bundle": row or None,
        "custody": stored.get("custody") or [],
    }


def _event_refs(finding: dict) -> list[int]:
    refs = finding.get("evidence")
    refs = refs if isinstance(refs, list) else []
    return [r["event"] for r in refs if isinstance(r, dict) and isinstance(r.get("event"), int)]


def _with_excerpts(finding, events, snapshot, baselines, excerpts, snapshot_type, sources) -> dict:
    """A finding's excerpts. "and N more" counts only what could really be shown, and a
    reference that leads nowhere is said, so nothing reads as more evidence than there is."""
    from checker.report import partly_cited

    try:
        found = excerpts(finding, events, snapshot or snapshot_type({}, {}), baselines)
        note = partly_cited(finding)
    except Exception:  # noqa: BLE001 - one finding's odd data loses its own excerpts only
        return {**_finding(finding), "excerpts": [], "missing": True, "cited": True}
    real = [e for e in found if e.get("where") or e.get("when")]
    real = [
        {**e, "from_server": str(e.get("where")) in sources, "when": _logged_at(e.get("when"))}
        for e in real
    ]
    refs = finding.get("evidence")
    refs = [r for r in refs if isinstance(r, dict)] if isinstance(refs, list) else []
    lost = sum(
        1
        for r in refs
        if "event" in r and not (isinstance(r["event"], int) and 0 <= r["event"] < len(events))
    )
    beyond = len(refs) - lost - len(real)
    if beyond > 0:
        real.append({"where": "", "when": "", "text": f"… and {beyond} more"})
    if real and note:
        real.append({"where": "", "when": "", "text": note})
    return {
        **_finding(finding),
        "excerpts": real,
        "missing": lost > 0 or snapshot is None,
        "cited": bool(refs),
    }


def when(moment: object) -> str:
    """A time as people read it. Anything else is shown as it is."""
    if moment is None:
        return ""
    try:
        parsed = datetime.fromisoformat(str(moment))
        return (
            parsed.astimezone(UTC).strftime("%-d %b %Y, %H:%M UTC")
            if parsed.tzinfo
            else str(moment)
        )
    except (ValueError, OverflowError):
        return str(moment)


# Each way a server can stand towards a threat: its colour and what to call it, worst first.
THREAT_GROUPS = {
    "vulnerable": ("critical", "Open to this threat now"),
    "cant_judge": ("unknown", "May be open: the check can't tell"),
    "old_code": ("high", "Fix installed, but old code may still be running"),
    "partial": ("unknown", "Can't tell: the check saw only part of the software list"),
    "partial_web": ("unknown", "Can't tell: the check saw only part of the web folders"),
    "partial_both": (
        "unknown",
        "Can't tell: the check saw only part of the software list and of the web folders",
    ),
    "unreadable": ("critical", "Its result can't be read"),
    "not_covered": ("unknown", "This threat update doesn't cover this kind of server"),
    "not_yet": ("unknown", "Not checked for this threat yet"),
    "doubtful": ("unknown", "No sign of exposure, but its result can't be relied on right now"),
    "fixed": ("elevated", "Were open while it was active, fixed now"),
    "maybe_fixed": ("elevated", "May have been open while it was active, fixed now"),
    "kept_off": ("removed", "Not checked for this threat, by your settings"),
    "removed": ("removed", "No longer on your list of servers"),
    "clear": ("low", "No sign of exposure"),
}


def _stands(host: FleetHost, pack, applies: dict) -> str:
    """How one server stands towards one threat. "Clear" has to be earned, as green does:
    an analysis that applied this version of this pack and found nothing, with no doubts."""
    if host.removed:
        return "removed"
    if host.state == "unreadable":
        return "unreadable"
    if host.state != "analysed":
        return "not_yet"
    if pack.id not in applies.get(host.host, ()):
        return "kept_off"
    if host.packs_applied.get(pack.id) != pack.version:
        return "not_yet"
    record = host.pack_records.get(pack.id) or {}
    status = record.get("status")
    known = host.exposed.get(pack.id)  # what an earlier analysis could judge, if this one can't
    if status == "vulnerable" or known == "vulnerable":
        return "vulnerable"
    if status == "can't judge" and record.get("judged", True):
        return "cant_judge"
    if status == "can't judge":
        if known == "can't judge":
            return "cant_judge"
        partial = record.get("partial")
        if partial == "web_roots_and_packages":
            return "partial_both"
        return "partial_web" if partial == "web_roots" else "partial"
    if known == "can't judge":
        return "cant_judge"
    if status in ("not covered", "unknown release"):
        return "not_covered"
    if status == "fixed" and record.get("share"):
        # Still exposed as far as can be shown: a service on the old code, or no fix time.
        if not record.get("exposed_until"):
            return "old_code"
        # With no package history, the fix's time is only "at the latest".
        return "maybe_fixed" if _only_upper_limit(host, pack.id) else "fixed"
    if known == "fixed":
        return "maybe_fixed" if _only_upper_limit(host, pack.id) else "fixed"
    return "doubtful" if host.doubts else "clear"


# Which part of a threat each standing goes in (U.8): what needs doing leads, then what the
# check can't judge, which no filter hides, then servers open while the threat was active and
# fixed since: the likeliest to have been broken into, so in view (John, 2026-12-13). Clear,
# kept-off and removed servers are folded.
ACTION_NEEDED = ("vulnerable", "old_code")
FIXED_SINCE = ("fixed", "maybe_fixed")
CANT_JUDGE = (
    "cant_judge",
    "partial",
    "partial_web",
    "partial_both",
    "unreadable",
    "not_covered",
    "not_yet",
    "doubtful",
)
THREAT_FILTERS = ("open", "unsure")


def threat_details(stored: dict, show: str | None = None) -> dict:
    """Each threat with the servers it touches, worst first: those that need action, those
    the check can't judge, those fixed since the threat was active, then the rest folded
    with a count for each standing. A
    server is only ever "no sign of exposure": that's about this threat's versions, nothing
    more. `show` narrows the threats listed ("open": a server needs action; "unsure": the
    check can't judge one), never the summary, so doubt stays in sight above the list."""
    order = list(THREAT_GROUPS)
    threats = []
    open_hosts: set[str] = set()
    unsure_hosts: set[str] = set()
    for pack in stored["packs"]:
        rows: list[dict] = []
        for host in stored["hosts"]:
            standing = _stands(host, pack, stored["applies"])
            # Only from this pack version's own record: a server not checked
            # with it, kept off it or removed has no installs to show for it.
            installs = (
                install_lines(host.pack_records.get(pack.id)) if standing not in _NO_RECORD else []
            )
            rows.append(
                {
                    "host": host.host,
                    "key": standing,
                    "words": THREAT_GROUPS[standing][1],
                    "installs": installs,
                }
            )
        rows.sort(key=lambda r: (order.index(r["key"]), r["host"]))
        action = [r for r in rows if r["key"] in ACTION_NEEDED]
        unsure = [r for r in rows if r["key"] in CANT_JUDGE]
        past = [r for r in rows if r["key"] in FIXED_SINCE]
        other = [r for r in rows if r["key"] not in ACTION_NEEDED + CANT_JUDGE + FIXED_SINCE]
        open_hosts.update(r["host"] for r in action)
        unsure_hosts.update(r["host"] for r in unsure)
        counts: dict[str, int] = {}
        for r in other:
            counts[r["words"]] = counts.get(r["words"], 0) + 1
        threats.append(
            {
                "id": pack.id,
                "title": pack.title,
                "published": str(pack.published),
                "cves": pack.cves,
                "action": action,
                "unsure": unsure,
                "past": past,
                "other": other,
                "other_counts": list(counts.items()),
                # By section first, so a threat with a server needing action always comes
                # before one with only doubt, then by the standings' own order within it.
                "worst": (
                    0 if action else 1 if unsure else 2 if past else 3,
                    min((order.index(r["key"]) for r in rows), default=99),
                ),
                # "Clear" is earned: with none (and none fixed since), no server was judged
                # for this threat at all, so nothing may read as checked.
                "judged": any(r["key"] in ("clear", *FIXED_SINCE) for r in rows),
                "remediation": pack.remediation,
                "mitigations": [m.text for m in pack.mitigations],
                "references": [(url, reference_label(url)) for url in pack.references],
            }
        )
    threats.sort(key=lambda t: t["worst"])
    show = show if show in THREAT_FILTERS else None
    shown = [t for t in threats if show is None or (t["action"] if show == "open" else t["unsure"])]
    return {
        "threats": shown,
        "all_count": len(threats),
        "open_count": sum(1 for t in threats if t["action"]),
        "unsure_count": sum(1 for t in threats if t["unsure"]),
        "show": show,
        "open_hosts": sorted(open_hosts),
        "any_judged": any(t["judged"] for t in threats),
        "unsure_hosts": sorted(unsure_hosts),
        "threat_problem": bool(stored["problems"]),
        "retired": stored["retired"],
    }


def reference_label(url: str) -> str:
    """A reference link's words: the site and the last part of its address (John, 2026-12-13),
    so five advisories on one site read apart: "github.com: GHSA-w8hw-w9fx-j79w". An `id=`
    in the query names the page where the path doesn't (cve.org, Bugzilla); a bare number
    keeps the part before it ("issues/494"). The site always shows whole at its end, with
    any port, and a last part that could pass for another site's ("x: y", "a/b") isn't
    shown, so the words can't mislead about where the link goes."""
    try:
        parts = urlsplit(url)
        site = (parts.hostname or "").removeprefix("www.")
        port = parts.port
    except ValueError:
        return url[:80]
    if not site:
        return url[:80]
    if port is not None:
        site = f"{site}:{port}"
    if len(site) > 60:  # cut from the left: the end of a host name is what says whose it is
        site = "…" + site[-59:]
    ids = parse_qs(parts.query).get("id")
    segments = [unquote(s) for s in parts.path.split("/") if s]
    if ids and ids[0].strip():
        last = ids[0].strip()
    elif segments:
        last = segments[-1]
    else:
        return site
    if ":" in last or "/" in last:
        return site
    if not ids and last.isdigit() and len(segments) > 1 and not set(":/") & set(segments[-2]):
        last = f"{segments[-2]}/{last}"
    last = " ".join(last.split())
    if len(last) > 80:
        last = last[:79] + "…"
    return f"{site}: {last}" if last else site


_NO_RECORD = ("removed", "kept_off", "not_yet", "unreadable")
# The standing first, so a long path (a folder name anyone with the web
# account can choose) can't push it out of sight.
INSTALL_WORDS = {
    "vulnerable": "Open to this threat",
    "can't judge": "The check can't tell",
    "fixed": "Its newest version has the fix",
    "not affected": "Not affected",
}


def install_lines(record: object) -> list[str]:
    """Each install of a pack's application on one server (plan A.3), as a
    line: "Open to this threat: REDCap 17.3.9 in /var/www/html/redcap"."""
    if not isinstance(record, dict):
        return []
    lines = []
    for install in _list_of_dicts(record.get("applications"))[:20]:
        status = install.get("status")
        words = INSTALL_WORDS.get(status) if isinstance(status, str) else None
        name, path = install.get("name"), install.get("path")
        if not (words and isinstance(name, str) and isinstance(path, str)):
            continue
        version = install.get("version")
        shown = isinstance(version, str) and status != "can't judge"
        version = f" {version[:40]}" if shown else ""
        path = path if len(path) <= 200 else path[:199] + "…"
        lines.append(f"{words}: {name[:60]}{version} in {path}")
    return lines


def _list_of_dicts(value: object) -> list[dict]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def advice_details(advice: dict, enabled: bool) -> dict:
    """What the AI advisor said, for the host page. Its words are labelled as its own and
    never move the verdict. A newer request that came to nothing is said, so older advice
    doesn't pass for the latest. Proposals to change settings wait for the page that acts."""
    out = {
        "explain": None,
        "remediation": None,
        "nothing_came": [],
        "advice_unreadable": bool(advice.get("unreadable")),
        "advisor_off": not enabled and not advice,
    }
    try:
        for role, name in (("explain", "explanation"), ("remediation", "suggested steps")):
            later = (advice.get(role) or {}).get("later")
            if isinstance(later, dict):
                out["nothing_came"].append(
                    {"name": name, "at": later.get("at"), "note": later.get("note")}
                )
        explain = (advice.get("explain") or {}).get("answered")
        if explain and isinstance(explain.get("answer"), dict):
            answer = explain["answer"]
            settle = answer.get("what_would_settle_it")
            out["explain"] = {
                "meta": _advice_meta(explain),
                "verdict": answer.get("verdict"),
                "summary": answer.get("summary"),
                "important": _list_of_dicts(answer.get("most_important")),
                "innocent": _list_of_dicts(answer.get("innocent_explanations")),
                "settle": [str(q) for q in settle] if isinstance(settle, list) else [],
            }
        steps = (advice.get("remediation") or {}).get("answered")
        if steps and isinstance(steps.get("answer"), dict):
            answer = steps["answer"]
            out["remediation"] = {
                "meta": _advice_meta(steps),
                "urgency": answer.get("urgency"),
                "summary": answer.get("summary"),
                "stages": [
                    {"title": title, "steps": _list_of_dicts(answer.get(key))}
                    for title, key in (
                        ("Preserve evidence first", "preserve"),
                        ("Contain", "contain"),
                        ("Remove", "eradicate"),
                        ("Recover", "recover"),
                    )
                    if _list_of_dicts(answer.get(key))
                ],
                "tell": _list_of_dicts(answer.get("tell")),
            }
    except Exception:  # noqa: BLE001 - advice is extra: the findings still show, and say so
        return {**out, "explain": None, "remediation": None, "advice_unreadable": True}
    return out


def _advice_meta(record: dict) -> dict:
    declined = record.get("declined_by")
    return {
        "at": record.get("at"),
        "model": record.get("model_answered") or record.get("model_asked"),
        "stale": bool(record.get("stale")),
        "warning": record.get("warning"),
        "local": bool(record.get("local")),
        "declined_by": declined if isinstance(declined, list) else [],
        "redaction": record.get("redaction"),
    }


def elapsed(seconds: float) -> str:
    """How long a check has taken, to the second under an hour (U.7)."""
    seconds = max(int(seconds), 0)
    hours, rest = divmod(seconds, 3600)
    minutes, seconds = divmod(rest, 60)
    if hours:
        return f"{hours} h {minutes} min"
    if minutes:
        return f"{minutes} min {seconds} s"
    return f"{seconds} s"
