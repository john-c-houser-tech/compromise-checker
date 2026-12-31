"""The HTML report (DESIGN.md §13): one self-contained file per run, marked
confidential (policy §8), from each host's latest assessment.

Everything in it that came from a host — file names, log lines, command
lines — is the host's own text, which an intruder may have chosen: it is
HTML-escaped, control and bidirectional characters are shown as visible
escapes (so one name can't display as another), and the page loads nothing
from anywhere (its Content-Security-Policy forbids it)."""

from __future__ import annotations

import hashlib
import json
import math
import os
import secrets
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import webbrowser
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import groupby
from pathlib import Path
from typing import Any

import pyrage
from jinja2 import Environment, PackageLoader, select_autoescape
from markupsafe import Markup
from pyrage import x25519

from checker import __version__, attack
from checker.analysis import load_events, snapshot_of
from checker.analysis_limit import AnalysisStopped, analyze
from checker.assess import (
    count,
    events_of,
    load_assessment,
    packs_applied,
    store_assessment,
)
from checker.baseline import USABLE, OnlyStopped, no_usable, stopped_since, usable_bundles
from checker.checks import BANDS, CATEGORIES, CHECKS_VERSION
from checker.correlate import find_chains
from checker.evidence import EvidenceError, Store, open_text, who_and_where
from checker.scoring import DEFAULT_PRIOR, band_named, band_phrase, percent, prior_raise_of, score
from checker.snapshot import Snapshot
from checker.whitelist import Whitelist, reapply

MAX_EVIDENCE = 5  # excerpts shown per finding
MAX_TIMELINE = 300
MAX_MARKED = 20  # threat packs whose window the timeline marks (four marks each at most)
MAX_TEXT = 300


def current_versions() -> dict[str, int]:
    """What an assessment's evidence references depend on."""
    from checker.events import PARSER_VERSION
    from checker.scoring import SCORING_VERSION
    from checker.snapshot import SNAPSHOT_VERSION

    return {
        "checks": CHECKS_VERSION,
        "parser": PARSER_VERSION,
        "snapshot": SNAPSHOT_VERSION,
        "scoring": SCORING_VERSION,
    }


class Shown(str):
    """Text already made visible: printed as it is (then HTML-escaped)."""


# Characters that show as nothing, or change how what's around them looks:
# controls, formats (bidirectional overrides, zero-width), private use,
# surrogates, unassigned, combining and enclosing marks (an overlay can
# strike a name through), separators and every space but the plain one.
HIDDEN_CATEGORIES = {"Cc", "Cf", "Co", "Cs", "Cn", "Mn", "Me", "Zl", "Zp", "Zs"}
# Letters that display as blanks (Hangul fillers, the braille blank).
BLANK_LETTERS = {"\u115f", "\u1160", "\u3164", "\uffa0", "\u2800"}


def _escape(char: str) -> str:
    if char == "\\":
        return "\\\\"  # so a host can't write a fake escape: \\u202e
    if char != " " and (unicodedata.category(char) in HIDDEN_CATEGORIES or char in BLANK_LETTERS):
        code = ord(char)
        return f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"
    return char


def visible(value: Any, limit: int = MAX_TEXT) -> Shown:
    """Host text made safe to show: every character that displays as
    nothing or disguises what's around it becomes an escape like \\u202e (a
    backslash itself is doubled, so an escape can't be faked); cut at
    `limit` characters of output, never inside an escape."""
    if isinstance(value, Shown):
        return value
    if value is None:
        return Shown("")
    text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
    out, length = [], 0
    for char in text:
        piece = _escape(char)
        if length + len(piece) > limit:
            out.append("…")
            break
        out.append(piece)
        length += len(piece)
    return Shown("".join(out))


def _finalize(value: Any) -> Any:
    """Jinja's last step for every printed value: the template's own markup
    (macros) passes; everything else is made visible, whether or not the
    template asked."""
    if isinstance(value, Markup):
        return value
    return visible(value)


def _brief(item: dict | None, limit: int = MAX_TEXT) -> str:
    if not item:
        return "(none)"
    return visible(
        " ".join(f"{k}={v}" for k, v in item.items() if v not in (None, "", [], {})), limit
    )


@dataclass
class HostReport:
    host: str
    row: Any
    assessment: dict
    manifest: dict
    custody: list
    findings: dict[str, list[dict]] = field(default_factory=dict)  # by category
    suppressed: list[dict] = field(default_factory=list)  # whitelisted, for the appendix
    timeline: list[dict] = field(default_factory=list)
    counts: dict[str, dict[str, int]] = field(default_factory=dict)
    # The advisor's latest record per role for this bundle (policy §9).
    advice: dict[str, dict] = field(default_factory=dict)
    # What the findings' evidence points into, for the advisor's case file.
    events: list = field(default_factory=list)
    snapshot: Snapshot | None = None
    baselines: dict[str, Snapshot | None] = field(default_factory=dict)


def excerpts(
    finding: dict, events, snapshot: Snapshot, baselines: dict[str, Snapshot]
) -> list[dict]:
    """What each piece of a finding's evidence says, briefly. A log excerpt's `where` is the
    log's name, which the host chose: a page that boxes server text should box that too."""
    shown = []
    for ref in finding.get("evidence", [])[:MAX_EVIDENCE]:
        if "event" in ref and 0 <= ref["event"] < len(events):
            event = events[ref["event"]]
            shown.append(
                {
                    "when": event.corrected[:19]
                    if event.corrected
                    else (f"{event.time[:19]} (host clock)" if event.time else ""),
                    "where": visible(event.source, 80),
                    "text": visible(event.line)
                    if event.line
                    else Shown(f"{event.type} {_brief(event.fields)}"),
                }
            )
        elif "item" in ref:
            section, key = ref["item"]
            item = (
                snapshot.sections.get(section).items if section in snapshot.sections else {}
            ).get(key)
            shown.append(
                {"when": "", "where": section, "text": Shown(f"{visible(key)}: {_brief(item)}")}
            )
        elif "change" in ref:
            against, section, key, how = ref["change"]
            now = snapshot.sections.get(section)
            current = (now.items if now else {}).get(key)
            before_snapshot = baselines.get(against)
            then = before_snapshot.sections.get(section) if before_snapshot else None
            previous = (then.items if then else {}).get(key)
            if how == "added":
                text = Shown(f"added: {visible(key)}: {_brief(current)}")
            elif how == "removed":
                text = Shown(f"removed: {visible(key)}: {_brief(previous)}")
            else:
                fields = sorted(set(current or {}) | set(previous or {}))
                before, after = previous or {}, current or {}
                changes = [
                    f"{f}: {visible(before.get(f), 80)} → {visible(after.get(f), 80)}"
                    for f in fields
                    if before.get(f) != after.get(f)
                ]
                text = Shown(f"changed: {visible(key)}: " + "; ".join(changes))
            shown.append({"when": "", "where": f"{section}, since the baseline", "text": text})
        elif "outside" in ref:
            address, port = (list(ref["outside"]) + [None, None])[:2]
            shown.append(
                {
                    "when": "",
                    "where": "the outside port scan",
                    "text": Shown(
                        f"{visible(address, 80)} port {visible(port, 10)} answered before and"
                        " after the collection; the server listed no listener for it"
                    ),
                }
            )
        elif "live" in ref and ref["live"][0] == "web_requests":
            requests = snapshot.live.get("web_requests") or {}
            shown.append(
                {
                    "when": "",
                    "where": "web requests, counted",
                    "text": _brief({"networks": len(requests.get("requests_by_network") or {})}),
                }
            )
        elif "live" in ref and ref["live"][0] == "mail_queues":
            for queue in snapshot.live.get("mail_queues", []):
                shown.append({"when": "", "where": "mail queue", "text": _brief(queue)})
        elif "live" in ref:
            _, pid = ref["live"]
            process = next(
                (p for p in snapshot.live.get("processes", []) if p.get("pid") == pid), None
            )
            keep = ("pid", "ppid", "comm", "exe", "cmdline", "uids", "start_time", "cwd", "covered")
            shown.append(
                {
                    "when": "",
                    "where": "running process",
                    "text": _brief({k: (process or {}).get(k) for k in keep}),
                }
            )
    more = len(finding.get("evidence", [])) - len(shown)
    if more > 0:
        shown.append({"when": "", "where": "", "text": f"… and {more} more"})
    if note := partly_cited(finding):
        shown.append({"when": "", "where": "", "text": note})
    return shown


def partly_cited(finding: dict) -> str | None:
    """Said on a finding that rests on more logged events than it cites."""
    left_out = finding.get("uncited")
    if not isinstance(left_out, int) or isinstance(left_out, bool) or left_out <= 0:
        return None
    cited = sum(1 for ref in finding.get("evidence") or [] if "event" in ref)
    return f"{cited:,} of {cited + left_out:,} logged events are listed, the most serious first."


def reassess(
    store: Store,
    row,
    recipients,
    assessment: dict,
    prior: tuple[float, str],
    whitelist: Whitelist | None,
    events: list,
) -> dict:
    """The assessment's findings with another whitelist or prior: the
    whitelist applied again, chains found again and the findings scored
    again, without running the checks (which could see another baseline by
    now). Stored as a new assessment; the earlier one is kept."""
    again = json.loads(json.dumps(assessment))
    again["analysed_at"] = datetime.now(UTC).isoformat()
    again["whitelist"] = reapply(
        again["findings"], whitelist, events=events, span=assessment.get("span")
    )
    chains = find_chains(again["findings"], events, assessment.get("previous_time"))
    # Exposure to the packs' threats raised the prior when it was analysed:
    # the same raise, whatever the prior is now.
    raised_by = assessment["score"].get("raised_by") or []
    raised = prior_raise_of(raised_by)
    again["score"] = score(again["findings"], prior[0], chains, raised, raised_by) | {
        "prior_source": prior[1],
        "chains": chains,
    }
    again["counts"] = count(again["findings"])
    store_assessment(store, row, recipients, again)
    return again


def whitelist_hash(assessment: dict) -> str | None:
    return (assessment.get("whitelist") or {}).get("hash")


OLDER_CHECKS = "analysed by an older version of the checks"


def out_of_date(
    assessment: dict,
    prior: tuple[float, str] | None,
    whitelist: Whitelist | None = None,
    packs: list | None = None,
    pack_problems: list[str] | None = None,
    check_packs: bool = True,
    check_whitelist: bool = True,
) -> tuple[list[str], list[str]]:
    """Why a stored assessment isn't what a report would say now: what means
    analysing again, and what means only scoring again. The report acts on
    these and the fleet view shows them, so the two can't disagree. A prior
    of None, or a check turned off, isn't compared."""
    analyse, rescore = [], []
    # Its evidence points into one parse of the bundle (event numbers,
    # snapshot keys): any newer parser or checks means analysing again.
    if assessment.get("versions") != current_versions():
        analyse.append(OLDER_CHECKS)
    # So do other packs: what they judge and detect isn't in the findings.
    if check_packs and (
        assessment.get("packs", []) != packs_applied(packs)
        or assessment.get("packs_not_applied", []) != list(pack_problems or [])
    ):
        analyse.append("the threat packs in force have changed")
    if analyse:  # analysing again settles the rest; an old format has none of it
        return analyse, rescore
    if (
        prior is not None
        and (
            assessment["score"]["prior"],
            assessment["score"]["prior_source"],
        )
        != prior
    ):
        rescore.append("the host's starting probability has changed")
    if check_whitelist:
        if whitelist_hash(assessment) != (whitelist.digest() if whitelist else None):
            rescore.append("the whitelist has changed")
        # A rule that has expired since the assessment stops suppressing.
        elif whitelist and whitelist.expired() != assessment["whitelist"].get("expired"):
            rescore.append("a whitelist rule has expired")
    return analyse, rescore


def host_report(
    store: Store,
    host: str,
    identity,
    recipients,
    bundle_id=None,
    prior: tuple[float, str] = (DEFAULT_PRIOR, "default"),
    whitelist: Whitelist | None = None,
    packs: list | None = None,
    pack_problems: list[str] | None = None,
) -> HostReport:
    """A host's latest (or a given) bundle, analysed with the current
    checks, whitelist, prior and threat packs: analysed again if its stored
    assessment is missing or older or applied other packs, reassessed if
    only the whitelist or prior changed."""
    rows = usable_bundles(store, host)
    if bundle_id is None and not rows:
        raise no_usable(store, host)
    row = store.bundle(bundle_id) if bundle_id else rows[-1]
    if row["host"] != host:
        raise EvidenceError(f"bundle {row['id']} is from {row['host']}, not {host}")
    if row["status"] not in USABLE:
        raise EvidenceError(f"bundle {row['id']} is {row['status']}: nothing to report")
    assessment = load_assessment(store, row["id"], identity)
    analyse, rescore = (
        out_of_date(assessment, prior, whitelist, packs, pack_problems)
        if assessment is not None
        else ([], [])
    )
    if assessment is None or analyse:
        assessment = analyze(
            store, host, identity, recipients, row["id"], prior, whitelist, packs, pack_problems
        )
    elif rescore:
        parsed = load_events(store, row, identity)
        events = parsed.events if parsed else events_of(store, row, identity, recipients)
        assessment = reassess(store, row, recipients, assessment, prior, whitelist, events)
    if bundle_id is None and (notes := stopped_since(store, host, row)):
        # Newer collections whose analysis was stopped: this is the latest that
        # wasn't, and the report says so first (D5; John, 2026-12-06).
        assessment = {**assessment, "notes": [*notes, *(assessment.get("notes") or [])]}
    parsed = load_events(store, row, identity)
    events = parsed.events if parsed else events_of(store, row, identity, recipients)
    snapshot = snapshot_of(store, row, identity, recipients)
    baselines = {}
    for finding in assessment["findings"]:
        for ref in finding.get("evidence", []):
            against = (ref.get("change") or [None])[0]
            if against and against not in baselines:
                try:
                    baselines[against] = snapshot_of(
                        store, store.bundle(against), identity, recipients
                    )
                except EvidenceError:
                    baselines[against] = None  # gone: its excerpts show the current side only
    summary = json.loads(open_text(row["summary"], identity) or "{}")
    report = HostReport(
        host=host,
        row=row,
        assessment=assessment,
        manifest=summary.get("manifest") or {},
        custody=store.custody_of(row["id"]),
        events=events,
        snapshot=snapshot,
        baselines=baselines,
    )
    from checker.advisor.advise import latest_advice

    report.advice = latest_advice(store, host, identity, row["id"], assessment.get("analysed_at"))
    in_effect = []
    for number, finding in enumerate(assessment["findings"], 1):
        finding = dict(
            finding, number=number, excerpts=excerpts(finding, events, snapshot, baselines)
        )
        if finding.get("suppressed_by"):
            report.suppressed.append(finding)
            continue  # in the appendix, with its rule; not in the timeline
        report.findings.setdefault(finding["category"], []).append(finding)
        counts = report.counts.setdefault(finding["category"], dict.fromkeys(BANDS, 0))
        counts[finding["band"]] += 1
        in_effect.append(finding)
    order = {band: i for i, band in enumerate(BANDS)}
    for listed in report.findings.values():
        listed.sort(key=lambda f: order[f["band"]])  # a maintenance window moves a band
    report.timeline = timeline_of(in_effect, events, assessment)
    return report


def steps_kept(by_finding: list[list[int]], limit: int) -> set[int]:
    """Which steps to show when there are more than `limit`. `by_finding`: each finding's steps
    in time order, the most serious finding first. The findings take turns, one step each: its
    first, then its two latest left, and so on. So no finding's steps, however many or however
    its log lines were dated, push out another's: a line forged to sit before or after an attack
    could otherwise fill both ends and leave the attack in the part not shown."""
    kept: set[int] = set()
    waiting = [deque(steps) for steps in by_finding if steps]
    turn = 0
    while waiting and len(kept) < limit:
        for steps in waiting:
            while steps:
                step = steps.popleft() if turn % 3 == 0 else steps.pop()
                if step not in kept:
                    kept.add(step)
                    break
            if len(kept) >= limit:
                break
        waiting = [steps for steps in waiting if steps]
        turn += 1
    return kept


def timeline_of(findings: list[dict], events: list, assessment: dict) -> list[dict]:
    """The logged events behind these findings, in order, with each threat pack's window. Past
    MAX_TIMELINE, the ones steps_kept chooses, and how many were left out at each place."""
    timeline: dict[int, dict] = {}
    cited: list[tuple[str, set[int]]] = []  # each finding's band and events
    for finding in findings:
        cited.append((finding.get("band", ""), set()))
        for ref in finding.get("evidence", []):
            index = ref.get("event")
            if isinstance(index, int) and 0 <= index < len(events) and events[index].corrected:
                entry = timeline.setdefault(
                    index,
                    {
                        "when": events[index].corrected,
                        "type": events[index].type,
                        "text": visible(events[index].line, 200)
                        if events[index].line
                        else _brief(events[index].fields, 200),
                        "findings": [],
                    },
                )
                if finding["title"] not in entry["findings"]:
                    entry["findings"].append(finding["title"])
                cited[-1][1].add(index)
    places = sorted(timeline, key=lambda i: timeline[i]["when"])
    ordered = [timeline[i] for i in places]
    if len(places) > MAX_TIMELINE:
        rank = {index: n for n, index in enumerate(places)}
        order = {band: n for n, band in enumerate(BANDS)}
        cited.sort(key=lambda c: order.get(str(c[0]), len(BANDS)))
        kept = steps_kept([sorted(c, key=rank.__getitem__) for _, c in cited], MAX_TIMELINE)
        ordered = []
        for shown, run in groupby(places, key=kept.__contains__):
            entries = [timeline[i] for i in run]
            if shown:
                ordered += entries
                continue
            s = "" if len(entries) == 1 else "s"
            ordered.append(
                {
                    "when": "",
                    "type": "",
                    "text": f"… {len(entries)} event{s} not shown …",
                    "findings": [],
                    "after": entries[0]["when"],  # its place among the threat packs' marks
                }
            )
    return sorted([*ordered, *exposure_marks(assessment)], key=lambda e: e.get("after", e["when"]))


def exposure_marks(assessment: dict) -> list[dict]:
    """The timeline's marks for each threat pack's window and the host's
    exposure in it (the assessment's `exposures`, checker.assess)."""
    marks = []

    def mark(when, text):
        if when:
            marks.append({"when": when, "type": "threat pack", "text": text, "findings": []})

    for item in (assessment.get("exposures") or [])[:MAX_MARKED]:
        named = f"{visible(item.get('pack'), 80)} v{visible(item.get('version'), 10)}"
        if not item.get("share"):
            continue  # never exposed: the window says nothing about this host
        mark(item.get("window_start"), f"{named}: the threat's window opens")
        mark(item.get("window_end"), f"{named}: the threat's window closes")
        if not item.get("judged", True):
            continue  # counted as exposed for want of a full listing: no dates of its own
        if item.get("exposed_from") != item.get("window_start"):
            mark(item.get("exposed_from"), f"{named}: the host is exposed from here")
        until = item.get("exposed_until")
        if until and until != item.get("window_end"):
            exact = item.get("fix_time_exact")
            mark(until, f"{named}: exposed until here" + ("" if exact else " at the latest"))
    return marks


def render(
    reports: list[HostReport], generated_by: tuple[str, str], advisor_enabled: bool = False
) -> str:
    environment = Environment(
        loader=PackageLoader("checker", "templates"),
        autoescape=select_autoescape(["html", "j2"], default=True),
        trim_blocks=True,
        lstrip_blocks=True,
        finalize=_finalize,
    )
    environment.filters["visible"] = visible
    environment.filters["percent"] = percent
    environment.filters["band_named"] = band_named
    environment.filters["band_phrase"] = band_phrase
    environment.filters["attack"] = attack.shown
    template = environment.get_template("report.html.j2")
    return template.render(
        reports=reports,
        bands=BANDS,
        categories=CATEGORIES,
        generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
        operator=generated_by[0],
        controller=generated_by[1],
        version=__version__,
        checks_version=CHECKS_VERSION,
        advisor_enabled=advisor_enabled,
    )


JSON_FORMAT = 1
JSON_TEXT_LIMIT = 4000


def _for_machines(value: Any) -> Any:
    """A value for the JSON report: every string made visible, as in the HTML report, so a
    host's invisible characters and control codes can't reach a log or a ticket as they are."""
    if isinstance(value, str):
        return str(visible(value, JSON_TEXT_LIMIT))
    if isinstance(value, dict):
        return {str(visible(k, 200)): _for_machines(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_for_machines(v) for v in value]
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    return str(visible(value, JSON_TEXT_LIMIT))


# What a finding says, without the references that only mean something inside one parse.
_JSON_FINDING = (
    "number",
    "check",
    "variant",
    "title",
    "category",
    "band",
    "summary",
    "entities",
    "entities_complete",
    "uncited",
    "first_seen",
    "last_seen",
    "new",
    "uncertain",
    "ratio",
    "contribution",
    "raised_by_pack",
    "maintenance",
    "suppressed_by",
    "attack",
)
_JSON_BUNDLE = (
    "id",
    "status",
    "started_at",
    "ended_at",
    "plaintext_sha256",
    "ciphertext_sha256",
    "collector_version",
)


def _json_finding(finding: dict) -> dict:
    shown = {key: finding.get(key) for key in _JSON_FINDING}
    shown["excerpts"] = [
        {k: e.get(k) for k in ("when", "where", "text")} for e in finding.get("excerpts") or []
    ]
    rule = finding.get("suppressed_by")
    if isinstance(rule, dict):  # not its file: that's a path on this machine
        shown["suppressed_by"] = {k: rule.get(k) for k in ("layer", "rule", "reason", "owner")}
    return shown


def _json_score(score: dict) -> dict:
    """The score, its references to findings given as the findings' numbers: its own are
    positions in a list this report doesn't export. Events aren't exported at all."""
    shown = dict(score or {})
    shown["contributors"] = [
        {k: (v + 1 if k == "finding" and isinstance(v, int) else v) for k, v in c.items()}
        for c in shown.get("contributors") or []
        if isinstance(c, dict)
    ]
    shown["chains"] = [
        {
            **{k: v for k, v in c.items() if k not in ("events", "findings")},
            "findings": [n + 1 for n in c.get("findings") or [] if isinstance(n, int)],
        }
        for c in shown.get("chains") or []
        if isinstance(c, dict)
    ]
    return shown


def _json_advice(advice: dict) -> dict:
    """What the report shows of the advisor. A proposal or a command it set aside stays out: a
    steered model's words mustn't reach a ticket looking like advice."""
    shown = {}
    for role, entry in advice.items():
        answered = entry.get("answered")
        later = entry.get("later")
        record = {}
        if answered:
            answer = answered.get("answer")
            if isinstance(answer, dict) and role == "whitelist":
                answer = {
                    "judged": [
                        {k: j.get(k) for k in ("id", "accepted", "hides", "reason")}
                        for j in answer.get("judged") or []
                    ]
                }
            elif isinstance(answer, dict) and role == "coverage":
                judged = answer.get("judged") or []
                answer = {
                    "offered": [
                        {k: j.get(k) for k in ("suggestion", "cited", "note", "action")}
                        for j in judged
                        if j.get("accepted")
                    ],
                    "set_aside": [j.get("reason") for j in judged if not j.get("accepted")],
                }
            record["answered"] = {
                "answer": answer,
                **{
                    k: answered.get(k)
                    for k in (
                        "at",
                        "assessed_at",
                        "bundle_id",
                        "model_asked",
                        "model_answered",
                        "declined_by",
                        "redaction",
                        "stale",
                        "local",
                        "warning",
                    )
                },
            }
        if later:
            record["came_to_nothing"] = {k: later.get(k) for k in ("at", "model_asked", "note")}
        if record:
            shown[role] = record
    return shown


def report_json(reports: list[HostReport], generated_by: tuple[str, str]) -> str:
    """The report for machines: SIEMs and tickets (docs/report-json.md). The same findings and
    masking as the HTML report. Text from a server is as untrusted here as there."""
    order = {band: i for i, band in enumerate(BANDS)}

    def worst_first(findings: list[dict]) -> list[dict]:
        return sorted(findings, key=lambda f: (order.get(f.get("band"), 9), f.get("number") or 0))

    hosts = []
    for report in reports:
        assessment = report.assessment
        bundle = {key: report.row[key] for key in _JSON_BUNDLE}
        bundle["collector_version"] = str(visible(bundle["collector_version"], 40))
        whitelist = assessment.get("whitelist")
        whitelist = whitelist if isinstance(whitelist, dict) else {}
        in_effect = [f for listed in report.findings.values() for f in listed]
        hosts.append(
            {
                "host": report.host,
                "bundle": bundle,
                "analysed_at": assessment.get("analysed_at"),
                "versions": assessment.get("versions"),
                # Without these, a check that didn't run reads as one that found nothing.
                "notes": assessment.get("notes") or [],
                "checks_not_run": [
                    {"check": c.get("check"), "status": c.get("status")}
                    for c in assessment.get("checks") or []
                    if isinstance(c, dict) and c.get("status") != "ran"
                ],
                "baseline_id": assessment.get("baseline_id"),
                "baseline_set_now": assessment.get("baseline_set_now"),
                "whitelist_rules_expired": whitelist.get("expired") or [],
                "score": _json_score(assessment.get("score")),
                "findings": [_json_finding(f) for f in worst_first(in_effect)],
                "suppressed": [_json_finding(f) for f in worst_first(report.suppressed)],
                "exposures": assessment.get("exposures") or [],
                "packs": assessment.get("packs") or [],
                "coverage": assessment.get("coverage"),
                "timeline": [
                    {k: e.get(k) for k in ("when", "after", "type", "text", "findings")}
                    for e in report.timeline
                ],
                # An AI model's words, never findings, and they don't change the score.
                "advisor": _json_advice(report.advice),
            }
        )
    who, where = generated_by
    return json.dumps(
        _for_machines(
            {
                "format": JSON_FORMAT,
                "generated_at": datetime.now(UTC).isoformat(),
                "generated_by": {"operator": who, "controller": where, "version": __version__},
                "hosts": hosts,
            }
        ),
        indent=1,
        sort_keys=True,
    )


def write_report(
    store: Store,
    hosts: list[str],
    identity: x25519.Identity,
    recipients: list[str],
    directory: Path,
    bundle_id: str | None = None,
    output: Path | None = None,
    priors: Callable[[str], tuple[float, str]] | None = None,
    whitelists: Callable[[str], Whitelist | None] | None = None,
    advisor_enabled: bool = False,
    plain: bool = False,
    packs: Callable[[str], tuple[list, list[str]]] | None = None,
    kind: str = "html",
    left_out: list[str] | None = None,
) -> Path:
    """Write the report as HTML, PDF or JSON (`kind`), encrypted to the evidence key
    (`report-….html.age`; read_report() reads the HTML) unless `plain`, owner-only either
    way, and add a `reported` entry, with the hash of the file as written, to each
    bundle's custody. `packs` gives a host's threat packs and why any
    isn't applied (checker.packs.choice.for_host). A host whose analysis, needed
    again, is stopped past its time is left out of a report on several, and
    added to `left_out` with why; the others are still reported."""
    if output is not None and not plain and not output.name.endswith(f".{kind}.age"):
        raise EvidenceError(
            f"an encrypted report's name ends in .{kind}.age ({output.name}); --plain writes"
            f" a plain {kind.upper()}"
        )
    if output is not None and plain and output.suffix != f".{kind}":
        raise EvidenceError(f"a plain {kind.upper()} report's name ends in .{kind} ({output.name})")
    priors = priors or (lambda _: (DEFAULT_PRIOR, "default"))
    whitelists = whitelists or (lambda _: None)
    packs = packs or (lambda _: ([], []))
    reports = []
    for h in hosts:
        try:
            reports.append(
                host_report(
                    store, h, identity, recipients, bundle_id, priors(h), whitelists(h), *packs(h)
                )
            )
        except AnalysisStopped as exc:
            if len(hosts) == 1:
                raise AnalysisStopped(f"{h}: {exc}", exc.limit, exc.run_out) from exc
            if left_out is not None:
                left_out.append(f"{h}: {exc}")
        except OnlyStopped as exc:
            if len(hosts) == 1:
                raise
            if left_out is not None:
                left_out.append(str(exc))
    if not reports:
        raise EvidenceError("every host's analysis was stopped past its time: nothing to report")
    hosts = [report.host for report in reports]
    if kind == "json":
        html = report_json(reports, who_and_where())
    else:
        html = render(reports, who_and_where(), advisor_enabled)
    if output is None:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        directory.chmod(0o700)  # also when it was already there
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        name = hosts[0] if len(hosts) == 1 else f"{len(hosts)}-hosts"
        output = directory / (f"report-{name}-{stamp}.{kind}" + ("" if plain else ".age"))
    data = html.encode("utf-8", "backslashreplace")  # never fails on stray text
    if kind == "pdf":
        data = pdf_from_html(html)
    if not plain:
        data = pyrage.encrypt(data, [x25519.Recipient.from_str(r) for r in recipients])
    # Written whole beside its place (mkstemp makes it owner-only) and then
    # moved there: a crash leaves the old file, a link at the path is
    # replaced rather than followed, and no one holding the old file open
    # can read the new.
    fd, partial = tempfile.mkstemp(dir=output.parent, prefix=".report-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(partial, output)
    except BaseException:
        Path(partial).unlink(missing_ok=True)
        raise
    digest = hashlib.sha256(data).hexdigest()
    for report in reports:
        store.custody(
            report.row["id"], "reported", {"report_sha256": digest, "encrypted": not plain}
        )
    return output


PDF_MEMORY_BYTES = 4 * 1024 * 1024 * 1024
PDF_SECONDS = 600
PDF_INSTALL = "pip install -e '.[pdf]', and the Pango libraries"


def pdf_from_html(html: str) -> bytes:
    """The report as a PDF, for sending, made in a limited process of its own: a report's text
    may be a compromised host's (checker/pdf_render.py). Anything going wrong there is an
    EvidenceError naming no text from the report."""
    script = Path(__file__).with_name("pdf_render.py")
    try:
        done = subprocess.run(  # noqa: S603 - this interpreter, the tool's own file
            [sys.executable, "-I", str(script), str(PDF_MEMORY_BYTES), str(PDF_SECONDS)],
            input=html.encode("utf-8", "backslashreplace"),
            capture_output=True,
            timeout=PDF_SECONDS + 30,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise EvidenceError(
            f"the PDF took over {PDF_SECONDS} seconds, so none was made: the report may be very"
            " large. The HTML report still works."
        ) from None
    if done.returncode == 0 and done.stdout.startswith(b"%PDF"):
        return done.stdout
    if done.returncode == 3:
        raise EvidenceError(f"PDF reports need: {PDF_INSTALL}")
    if done.returncode < 0 and done.returncode != -signal.SIGXCPU:
        raise EvidenceError(
            "making the PDF crashed, so none was made. A machine with no fonts does this: install"
            " one, such as fonts-dejavu or dejavu-sans-fonts. The HTML report still works."
        )
    raise EvidenceError(
        "the PDF couldn't be made, so none was: the report may be very large. The HTML report"
        " still works."
    )


def read_report(path: Path, identity: x25519.Identity | None) -> str:
    """A report's HTML: decrypted when it was written encrypted (.age). The
    one way in for anything that shows reports."""
    data = path.read_bytes()
    if path.suffix == ".age":
        if identity is None:
            raise EvidenceError("no evidence key here; pass --identity PATH")
        try:
            data = pyrage.decrypt(data, [identity])
        except pyrage.DecryptError as exc:
            raise EvidenceError(f"cannot decrypt {path.name}: {exc}") from None
    return data.decode("utf-8")


def latest_report(directory: Path) -> Path | None:
    """The newest report in the reports folder, encrypted or plain (by time,
    then by name, whose UTC stamp sorts by time where clocks are coarse)."""
    found = [
        p
        for p in directory.glob("report-*.html*")
        if p.name.endswith((".html", ".html.age")) and p.is_file() and not p.is_symlink()
    ]
    return _newest(found)


def _newest(paths: list[Path]) -> Path | None:
    return max(paths, key=lambda p: (p.stat().st_mtime, p.name)) if paths else None


# The page's own policy, sent as a header too: it loads nothing.
CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; form-action 'none';"
    " base-uri 'none'"
)
NO_TERMINAL_SECONDS = 600  # how long a report is shown with no terminal to press Enter in


def has_screen(environ: dict[str, str] | None = None, platform: str | None = None) -> bool:
    """Whether a graphical browser can be started here (not over SSH)."""
    environ = os.environ if environ is None else environ
    if (platform or sys.platform) == "darwin":
        return not environ.get("SSH_CONNECTION")
    return bool(environ.get("DISPLAY") or environ.get("WAYLAND_DISPLAY"))


def _launch(url: str) -> bool:
    try:
        browser = webbrowser.get()
    except webbrowser.Error:
        return False
    if isinstance(browser, webbrowser.GenericBrowser) and not isinstance(
        browser, webbrowser.BackgroundBrowser
    ):  # a text browser (lynx, w3m, $BROWSER): it would take the terminal
        return False
    return browser.open(url)


def view(
    path: Path,
    identity: x25519.Identity | None,
    browser: Callable[[str], bool] | None = None,
    ask: Callable[[str], str] = input,
    wait: Callable[[float], None] | None = None,
    say: Callable[[str], None] = print,
    screen: bool | None = None,
) -> None:
    """Show a report in the browser without writing it anywhere in plain. It
    is served from memory on 127.0.0.1, at an address no one can guess (a
    random port and a long random path), to requests naming that address
    as their host, never to be cached; until Enter is pressed, or, with no
    terminal, for ten minutes. Sandboxed browsers (snap, Flatpak), which
    can't read a private file, can read it; over SSH, it says how to see it
    through a forwarded port."""
    body = read_report(path, identity).encode("utf-8")
    route = f"/{secrets.token_urlsafe(32)}/{path.name.removesuffix('.age')}"

    class Show(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - the library's name
            port = self.server.server_address[1]
            if self.path != route or self.headers.get("Host") != f"127.0.0.1:{port}":
                self.send_error(404)
                return
            self.send_response(200)
            for name, value in (
                ("Content-Type", "text/html; charset=utf-8"),
                ("Content-Length", str(len(body))),
                ("Cache-Control", "no-store"),
                ("Content-Security-Policy", CSP),
                ("Referrer-Policy", "no-referrer"),
                ("X-Content-Type-Options", "nosniff"),
            ):
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:  # nothing on the terminal per request
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Show)
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}{route}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        if (has_screen() if screen is None else screen) and (browser or _launch)(url):
            say(f"Showing {path.name} in your browser, from memory: nothing is written in plain.")
        else:
            say(
                f"Showing {path.name} at {url}\n"
                f"From another machine: ssh -L {port}:127.0.0.1:{port} THIS-HOST, then open"
                " that address there."
            )
        try:
            ask("Press Enter to stop showing it: ")
        except EOFError:
            minutes = NO_TERMINAL_SECONDS // 60
            say(f"No terminal to press Enter in: it is shown for {minutes} minutes.")
            (wait or time.sleep)(NO_TERMINAL_SECONDS)
    finally:
        server.shutdown()
        server.server_close()
