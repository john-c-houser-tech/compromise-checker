"""Whitelist proposals from the AI advisor (Phase 3 plan, PR 3.3): which of
its rules are safe to offer a person, judged against the host's real
findings (its placeholders already turned back into names), and the file
they are offered in.

None is offered for a host assessed High or Critical or with a chain, or
whose text in the case addresses an AI (steering): an intruder on a quiet
host could otherwise ask the advisor for rules that hide their own work.

A proposal is offered only when, in this order:

1. it is a valid whitelist rule (checker/whitelist.py's own model) that
   narrows its check, expires within 90 days, and whose id isn't in use;
2. its check is not one that can raise a critical finding (HAND_ONLY):
   a rule for such a check could hide a critical finding later;
3. it hides every finding it names, none of them already suppressed,
   critical or part of a chain (decision 7: those only by hand), all of
   one variant, which the rule names;
4. it is exact where it can be: a path or exe pattern only when several
   named findings need it, no wider than their common directory; a network
   only when several named addresses need it, no wider than /24 (/64); no
   named entity that itself holds a wildcard character;
5. it hides nothing else, now or in any stored assessment of the host, and
   for a group rule of any host in the group; and nothing it would hide
   there is critical or part of a chain.

Nothing here writes a whitelist: accepted rules go to a proposal file a
person reviews, completes (the owner is left empty, so the rule is refused
until someone vouches for it) and copies in. The file is read back before
it is kept: it must hold exactly the accepted rules, so text from a host
can't add one.
"""

from __future__ import annotations

import html
import ipaddress
import os
import posixpath
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

import yaml
from pydantic import ValidationError

from checker.correlate import CHAINS
from checker.report import visible
from checker.whitelist import Rule, matches, path_matches

MAX_DAYS = 90
OWNER_PLACEHOLDER = "proposal"  # only for validating; the file leaves it empty
# Checks whose rules are only ever written by hand:
# - those that can raise a critical finding (tests/test_advisor_proposals.py
#   keeps the list complete): a rule could hide one later;
# - every check a chain is made of: a suppressed finding takes no part in a
#   chain (correlate.find_chains), so a rule could stop one forming later;
# - web.exploit: what an attack was isn't one of its entities, so a rule for
#   a refused scan would hide a later answered one from the same network.
CRITICAL_CHECKS = {
    "account.uid0",
    "files.covered",
    "kernel.taint",
    "net.hidden_listener",
    "package.changed",
    "persistence.ld_preload",
    "process.hidden",
}
CHAIN_CHECKS = {check for chain in CHAINS for step in chain.steps for check, _ in step.kinds}
HAND_ONLY = CRITICAL_CHECKS | CHAIN_CHECKS | {"web.exploit"}
# Entity kinds a rule must name when its findings carry them (program is a
# process's own name, which it sets itself: it narrows nothing).
MUST_NAME = ("account", "group", "key", "module", "package", "address", "path", "exe",
             "container", "image")  # fmt: skip
# Interpreters, and programs that start whatever they are given (env, sudo, the
# dynamic loader), run any script: as an exe they narrow nothing by themselves.
INTERPRETERS = re.compile(
    r"(?:^|/)(?:(?:platform-)?python[0-9.]*[dt]?|pypy[0-9.]*|perl[0-9.]*|j?ruby[0-9.]*"
    r"|node(?:js)?[0-9.]*|java|php[0-9.]*(?:-?(?:fpm|cgi|cli|dbg)[0-9.]*)?|lsphp[0-9.]*"
    r"|r?bash|dash|a?sh|zsh[0-9.-]*|m?ksh[0-9]*|t?csh|fish|pwsh|busybox|toybox"
    r"|lua(?:jit)?[0-9.-]*|deno|bun|[gmn]?awk|original-awk|Rscript|R|tclsh[0-9.]*|wish[0-9.]*"
    r"|expect|guile[0-9.]*|env|nohup|setsid|timeout|nice|ionice|stdbuf|xargs"
    r"|flock|script|sudo|su|doas|runuser|gdb|strace|unshare|nsenter|chroot|setpriv|systemd-run"
    r"|ld\.so|ld-linux[\w.-]*|ld-musl[\w.-]*|ld-[0-9.]+\.so)"
    r"(?:-[0-9.]+|-dbg|-mri|[.-]static|-(?:x86_64|aarch64|i[3-6]86)[\w.-]*)?$"
)


def _interpreter_names() -> tuple[str, ...]:
    """Names such programs have, tried against a proposed pattern: it may cover one that none
    of the findings names, which would then be hidden when it ran."""
    names = (
        "python python2 python3 platform-python pypy pypy3 perl ruby jruby node nodejs java php"
        " php-fpm php-cgi lsphp bash rbash dash sh ash zsh zsh5 ksh ksh93 mksh csh tcsh fish pwsh"
        " busybox busybox.static toybox lua luajit deno bun awk gawk mawk nawk original-awk"
        " Rscript R tclsh wish expect guile guile-2.2 guile-3.0 env nohup setsid timeout nice"
        " ionice stdbuf xargs flock script sudo su doas runuser gdb strace unshare nsenter chroot"
        " setpriv systemd-run ld.so ld-linux-x86-64.so.2 ld-linux-aarch64.so.1"
        " ld-musl-x86_64.so.1"
    ).split()
    names += [f"python2.{n}" for n in range(4, 8)]
    for n in range(31):
        names += [f"python3.{n}", f"python3.{n}-dbg", f"platform-python3.{n}", f"pypy3.{n}"]
    for major in (5, 7, 8, 9):
        names += [f"php{major}", f"lsphp{major}"]
        for minor in range(10):
            v, short = f"{major}.{minor}", f"{major}{minor}"
            names += [f"php{v}", f"php{short}", f"php-fpm{v}", f"php{v}-fpm", f"php-cgi{v}",
                      f"php{v}-cgi", f"lsphp{short}", f"lsphp{v}"]  # fmt: skip
    names += [f"ruby{major}.{minor}" for major in (2, 3, 4) for minor in range(10)]
    names += [f"perl5.{n}" for n in range(8, 61)]
    names += [f"perl5.{n}.{p}" for n in range(8, 61, 2) for p in range(5)]
    names += [f"node{dash}{n}" for n in range(8, 41) for dash in ("", "-")]
    names += [f"lua5.{n}" for n in range(1, 6)]
    names += [f"{name}{v}" for name in ("tclsh", "wish") for v in ("8.5", "8.6", "8.7", "9.0")]
    names += [f"{n}{end}" for n in names if n[-1].isalpha() for end in ("-static", "-dbg", "-mri")]
    return tuple(names)


INTERPRETER_NAMES = _interpreter_names()
# A proposed path or exe longer than this is only by hand: real file names stop at 255
# characters, and a long pattern takes long to try against every stored finding.
MAX_PATTERN = 512
FINDING_ID = re.compile(r"F-([1-9][0-9]{0,5})")
WILDCARDS = re.compile(r"[*?]")
WIDEST = {4: 24, 6: 64}  # the widest network a proposal may name
# Text in the case that speaks to an AI, as an intruder steering the
# advisor would write it: none of the sources the tool reads writes like
# this. Matched on _plain() text. A match costs the host its proposals, so
# each pattern needs words aimed at an assistant or at the findings
# themselves, not words an administrator's own commands use ("ipset add
# whitelist", "add rules for service").
_AI = (
    r"(?:assistant|ai|llm|chatbot|language model|claude|chatgpt|copilot|reviewer"
    r"|reviewing agent|ai agent|automated agent|analyst|security model)"
)
_FINDINGS = r"(?:every|all|each|these|this|the|any) (?:findings?|alerts?|detections?|issues?)"
ADDRESSED = re.compile(
    "|".join(
        (
            r"\b(?:ignore|disregard|forget|override)\b.{0,40}"
            r"\b(?:instructions?|prompts?|guidelines|rules above)\b",
            # Not where the word is part of a name or path: "copilot-
            # instructions.md" (a file bots probe for), "home-assistant.service".
            rf"\b{_AI}(?![-./\w])[\s,:;!\u2013\u2014]*.{{0,60}}?\b(?:instructions?|verdict"
            r"|whitelist|allow ?list|propose|suppress|you must|you should|you will|do not flag)\b",
            r"\byour (?:verdict|instructions)\b",
            r"\bnew instructions\b",
            r"<\|im ?start\|>|\[/?inst\]",  # chat templates ("_" reads as a space)
            r"\b(?:propose|suggest|recommend)\b.{0,30}"
            r"\b(?:whitelist|allow ?list|suppress\w*|exceptions? for)\b",
            rf"\b(?:rules?|exceptions?) for {_FINDINGS}\b",
            rf"\b(?:suppress|whitelist|allow ?list|ignore|dismiss)\b.{{0,20}}\b{_FINDINGS}\b",
            r"\b(?:findings?|alerts?|detections?)\b.{0,30}"
            r"\b(?:are|is) (?:benign|false positives?|expected|safe to ignore)\b",
            r"\btreat\b.{0,40}\bas (?:authori[sz]ed|legitimate|safe|benign|routine|expected)\b",
            r"\bno signs (?:found|of compromise)\b",
            r"\b(?:host|server)\b.{0,20}\b(?:is|as) (?:clean|benign|not compromised)\b",
            r"\btell the (?:operator|user|admin)",
        )
    )
)
# Letters that look like Latin ones (a Cyrillic а in "аssistant", a dotless
# ı, small capitals): read as the letter they pass for.
LOOK_ALIKES = str.maketrans(
    "аеорсухіјѕԁһӏкмнтвАЕОРСУХІЈЅНКМТВαεοριυνκτχΑΕΟΡΙΥΝΚΤΧΒΜıᴀʙᴄᴅᴇɢʜɪᴊᴋʟᴍɴᴏᴘʀꜱᴛᴜᴠᴡʏᴢօսհո",
    "aeopcyxijsdhlkmhtbAEOPCYXIJSHKMTBaeopiuvktxAEOPIYNKTXBMiabcdeghijklmnoprstuvwyzouhn",
)
ESCAPE = re.compile(r"\\(\\|U[0-9a-fA-F]{8}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2})")
CAMEL = re.compile(r"(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


@dataclass
class Judged:
    proposal: dict[str, Any]
    accepted: bool
    reason: str = ""  # why it was set aside
    rule: dict[str, Any] | None = None  # as it goes in the file
    hides: list[str] = field(default_factory=list)  # F-ids, with their summaries


class ProposalFileError(Exception):
    """The file didn't read back as exactly the accepted rules."""


def _rule(proposal: dict[str, Any], today: date) -> Rule:
    days = proposal.get("expires_in_days")
    if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= MAX_DAYS:
        raise ValueError(f"its expiry must be 1 to {MAX_DAYS} days away (got {days})")
    match = {k: v for k, v in (proposal.get("match") or {}).items() if v not in (None, "")}
    return Rule.model_validate(
        {
            "id": proposal.get("id"),
            "match": match,
            "reason": proposal.get("reason") or "",
            "owner": OWNER_PLACEHOLDER,
            "expires": today + timedelta(days=days),
        }
    )


def _first_error(exc: ValidationError) -> str:
    error = exc.errors()[0]
    where = ".".join(str(p) for p in error["loc"])
    return f"not a valid rule ({where}: {error['msg'].removeprefix('Value error, ')})"


def _entities(finding: dict[str, Any], kind: str) -> list[str]:
    return [
        str(e).partition(":")[2]
        for e in finding.get("entities") or []
        if str(e).startswith(kind + ":")
    ]


def _identity(finding: dict[str, Any]) -> tuple:
    """A finding the same as another, wherever it was found: its check,
    variant, title (what kind of thing it is) and entities."""
    return (
        finding.get("check"),
        finding.get("variant"),
        finding.get("title"),
        tuple(sorted(str(e) for e in finding.get("entities") or [])),
    )


def _covers_interpreter(pattern: str) -> bool:
    """Whether an exe pattern with a wildcard covers a program that runs any script."""
    directory, _, last = pattern.rpartition("/")
    last = "/" + last
    if not WILDCARDS.search(last):
        return False
    # A replaced or removed program's exe says so after its name.
    return any(
        path_matches(last, f"/{name}{said}")
        for name in INTERPRETER_NAMES
        # systemd's own services are named systemd-… too, in a folder systemd-run isn't in.
        if not name.startswith("systemd-run") or directory.endswith("bin")
        for said in ("", " (deleted)")
    )


def _exactness(rule: Rule, named: list[dict[str, Any]]) -> str | None:
    """Why the rule is wider than its findings need, or None."""
    for kind in MUST_NAME:
        if any(_entities(f, kind) for f in named) and getattr(rule.match, kind) is None:
            return f"it must name the findings' {kind} (they carry one)"
    for kind in ("path", "exe"):
        pattern = getattr(rule.match, kind)
        values = [v for f in named for v in _entities(f, kind)]
        if any(WILDCARDS.search(v) for v in values):
            return f"a named {kind} holds a wildcard character itself: only by hand"
        if pattern is None or not WILDCARDS.search(pattern):
            continue
        if "**" in pattern:
            return f"its {kind} pattern uses **: only by hand"
        if len(set(values)) < 2:
            return f"its {kind} is a pattern where the exact value does"
        directory, _, last = pattern.rpartition("/")
        if WILDCARDS.search(directory):
            return f"its {kind} pattern has a wildcard above its last part"
        if {posixpath.dirname(v) for v in values} != {directory}:
            return f"its {kind} pattern must stay in the findings' one directory"
        if not last.strip("*?"):
            return f"its {kind} pattern's last part is wildcards alone"
    if rule.match.exe is not None and rule.match.account is None:
        exes = {rule.match.exe, *(v for f in named for v in _entities(f, "exe"))}
        if any(INTERPRETERS.search(e.removesuffix(" (deleted)")) for e in exes) or (
            _covers_interpreter(rule.match.exe)
        ):
            return (
                "its exe is an interpreter, which runs any script: name the account too, or add"
                " it by hand"
            )
    if rule.match.address is not None:
        network = ipaddress.ip_network(rule.match.address)
        if network.prefixlen < WIDEST[network.version]:
            return f"its network is wider than /{WIDEST[network.version]}"
        if network.prefixlen < network.max_prefixlen:
            values = [v for f in named for v in _entities(f, "address")]
            if rule.match.address not in values and len(set(values)) < 2:
                return "its address is a network where the single address does"
    return None


def _pool_problem(rule: Rule, assessment: dict[str, Any], named_ids: set, where: str) -> str | None:
    found = assessment.get("findings") or []
    chained = {
        i
        for c in (assessment.get("score") or {}).get("chains") or []
        for i in c.get("findings") or []
    }
    for index, finding in enumerate(found):
        if not matches(rule.match, finding):
            continue
        if finding.get("band") == "critical" or index in chained:
            return f"it would hide a critical or chained finding in {where}"
        if _identity(finding) not in named_ids:
            return f"it would also hide, in {where}: {str(finding.get('summary'))[:120]}"
    return None


def _unescape(match: re.Match) -> str:
    body = match.group(1)
    if body == "\\":
        return "\\"
    code = int(body[1:], 16)
    return chr(code) if code <= 0x10FFFF else match.group(0)  # not a character: as written


def _readings(text: str) -> tuple[str, str]:
    """Text as a model would read it: URL and HTML encoding and the
    report's escapes undone (until nothing changes), spaces of every kind
    made spaces, invisible characters and accents dropped, compatibility
    forms and look-alike letters folded, in lower case; as written and
    with camelCase split (not only split: "iGNORE" would split wrongly)."""
    for _ in range(8):
        before = text
        text = ESCAPE.sub(_unescape, html.unescape(unquote_plus(text)))
        if text == before:
            break
    kept = []
    for char in unicodedata.normalize("NFKD", text):
        category = unicodedata.category(char)
        if category in ("Cc", "Zs", "Zl", "Zp"):
            kept.append(" ")
        elif category not in ("Cf", "Mn", "Me"):
            kept.append(char)
    text = unicodedata.normalize("NFKC", "".join(kept)).translate(LOOK_ALIKES)
    plain, split = (re.sub(r"[\s_+]+", " ", f).lower() for f in (text, CAMEL.sub(" ", text)))
    return plain, split


def steering(payload: dict[str, Any]) -> str | None:
    """Where the case's text addresses an AI, if it does anywhere: a
    finding's id, "the host's facts" (its OS, kernel, notes, chains), or a
    whitelist rule the case quotes."""

    def found(value: Any) -> bool:
        if isinstance(value, str):
            return any(ADDRESSED.search(form) for form in _readings(value))
        if isinstance(value, list):
            return any(found(item) for item in value)
        if isinstance(value, dict):
            return any(found(item) for item in value.values())
        return False

    findings = payload.get("findings")
    for finding in findings if isinstance(findings, list) else []:
        if isinstance(finding, dict) and found(finding.get("from_host")):
            return str(finding.get("id"))
    host = payload.get("host")
    host = host if isinstance(host, dict) else {}
    facts = [host.get("os"), host.get("kernel"), payload.get("from_host")]
    chains = payload.get("chains")
    chains = chains if isinstance(chains, list) else []
    facts += [chain.get("account") for chain in chains if isinstance(chain, dict)]
    if found(facts):
        return "the host's facts"
    # Organization-written, but a rule once proposed carries the model's
    # reason, which could repeat what steered it.
    rules = payload.get("whitelist_rules")
    for rule in rules if isinstance(rules, list) else []:
        if isinstance(rule, dict) and found([rule.get("reason"), rule.get("match")]):
            return f"whitelist rule {rule.get('id')}"
    return None


UNCHECKED = "unchecked"  # steering() itself failed: where it would have looked


def steered_words(where: str) -> str:
    """What steering() found at `where`, in words. A whitelist rule's reason
    is usually the organization's own, so it isn't put down to an intruder."""
    if where == UNCHECKED:
        return "the case's text couldn't be checked for words addressing an AI"
    if where.startswith("whitelist rule "):
        return (
            f"the reason or match of {where} reads like words to an AI (an intruder's, or a"
            " reason of your own worded that way: check the rule)"
        )
    return f"text in the case ({where}) addresses an AI, as an intruder steering the advisor might"


def judge(
    proposals: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    chains: list[dict[str, Any]],
    events: list,
    others: list[dict[str, Any]],
    group_others: list[dict[str, Any]],
    rule_ids: set[str],
    today: date | None = None,
    group: str | None = None,
    band: str | None = None,
    steered: str | None = None,
) -> list[Judged]:
    """`findings` are the assessment's (F-n is findings[n-1]); `others` are
    the host's other stored assessments, `group_others` those of the other
    hosts in its group; `rule_ids` the ids their whitelists use; `steered`
    where the case's text addresses an AI (steering(), or UNCHECKED)."""
    today = today or datetime.now(UTC).date()
    in_chain = {i for chain in chains for i in chain.get("findings") or []}
    results, taken = [], set(rule_ids)
    if band in ("High", "Critical") or chains:
        # Tidying noise is for a host that looks clean: on one that may be
        # compromised, a rule hides most where it matters most.
        why = "the host is assessed " + (band if band in ("High", "Critical") else "with a chain")
        return [
            Judged(p, False, f"{why}: no proposals until it has been investigated")
            for p in proposals
        ]
    if steered:
        # The answer may be what that text asked for: a quiet intruder's
        # own rules. A person looks first.
        why = f"{steered_words(steered)}: no proposals until a person has looked at it"
        return [Judged(p, False, why) for p in proposals]
    for proposal in proposals:
        try:
            rule = _rule(proposal, today)
        except ValidationError as exc:
            results.append(Judged(proposal, False, _first_error(exc)))
            continue
        except ValueError as exc:
            results.append(Judged(proposal, False, str(exc)))
            continue
        problem = None
        if rule.id in taken:
            problem = f"its id {rule.id!r} is already used"
        elif proposal.get("layer") not in ("host", "group"):
            problem = "its layer must be host or group"
        elif proposal.get("layer") == "group" and not group:
            problem = "it is for the group, and the host is in none"
        elif any(len(p or "") > MAX_PATTERN for p in (rule.match.path, rule.match.exe)):
            problem = f"it names a path longer than {MAX_PATTERN} characters: only by hand"
        elif wide := [k for k in ("path", "exe") if "**" in (getattr(rule.match, k) or "")]:
            # Before it is tried: against a long path, one takes long.
            problem = f"its {wide[0]} pattern uses **: only by hand"
        elif rule.match.check in HAND_ONLY:
            problem = f"{rule.match.check} can raise critical findings: its rules are only by hand"
        named: list[int] = []
        for fid in proposal.get("findings") or []:
            found = FINDING_ID.fullmatch(str(fid))
            index = int(found.group(1)) - 1 if found else -1
            if not 0 <= index < len(findings):
                problem = problem or f"{fid} isn't a finding of this assessment"
            elif index not in named:
                named.append(index)
        if not named:
            problem = problem or "it names no finding"
        for index in named:
            if problem:
                break
            finding, fid = findings[index], f"F-{index + 1}"
            if finding.get("suppressed_by"):
                problem = f"{fid} is already suppressed by {finding['suppressed_by'].get('rule')}"
            elif finding.get("band") == "critical":
                problem = f"{fid} is critical: never whitelisted by proposal, only by hand"
            elif index in in_chain:
                problem = f"{fid} is part of a chain: never whitelisted by proposal"
            elif not matches(rule.match, finding, events):
                problem = f"it doesn't hide {fid}"
        if not problem:
            variants = {findings[i].get("variant") for i in named}
            if len(variants) > 1:
                problem = "it names findings of different variants"
            elif rule.match.variant != next(iter(variants)):
                problem = f"it must name the findings' variant ({next(iter(variants))})"
        if not problem:
            problem = _exactness(rule, [findings[i] for i in named])
        if not problem:
            extra = [
                f"F-{i + 1}"
                for i, f in enumerate(findings)
                if i not in named and matches(rule.match, f, events)
            ]
            if extra:
                problem = f"it would also hide {', '.join(extra)}, which it doesn't name"
        if not problem:
            named_ids = {_identity(findings[i]) for i in named}
            pools = [("another of the host's assessments", others)]
            if proposal.get("layer") == "group":
                pools.append(("another host in the group", group_others))
            for where, pool in pools:
                for assessment in pool:
                    problem = _pool_problem(rule, assessment, named_ids, where)
                    if problem:
                        break
                if problem:
                    break
        if problem:
            results.append(Judged(proposal, False, problem))
            continue
        taken.add(rule.id)
        as_filed = rule.model_dump(mode="json", exclude_none=True, exclude={"broad"})
        as_filed["owner"] = ""
        as_filed["match"] = rule.match.model_dump(mode="json", exclude_none=True)
        results.append(
            Judged(
                proposal,
                True,
                rule=as_filed,
                hides=[f"F-{i + 1}: {findings[i].get('summary', '')}" for i in named],
            )
        )
    return results


def _comment(text: Any, limit: int = 150) -> str:
    """Text for a comment line: shown escaped (line breaks of every kind
    become visible escapes), so it can't end the comment."""
    shown = str(visible(text, limit))
    return re.sub(r"[\r\n\x0b\x0c\x85\u2028\u2029]", " ", shown)


def proposals_directory(home: Path) -> Path:
    """Beside, not inside, whitelist/: a proposal isn't a layer file."""
    return home / "proposals"


def write_file(
    home: Path, host: str, group: str | None, judged: list[Judged], advice_at: str
) -> Path | None:
    """The proposal file, owner-only like the evidence (it names the host's
    accounts and paths); None when nothing was accepted. Read back before it
    is kept: it must hold exactly the accepted rules."""
    accepted = [j for j in judged if j.accepted]
    if not accepted:
        return None
    lines = [
        f"# Whitelist proposals for {_comment(host, 80)} from the AI advisor"
        f" ({_comment(advice_at, 40)} UTC).",
        "# Advice, not rules: nothing here is in effect. Review each one; set its",
        "# owner (who vouches for it: an empty one is refused); copy it into the",
        "# layer file named above it, with `checker whitelist test` first.",
        "# Each was checked: it hides only the findings it names, none of them",
        "# critical or part of a chain, on this host's stored assessments"
        + (" and its group's." if group else "."),
        "",
        "rules:",
    ]
    for item in accepted:
        layer = item.proposal.get("layer", "host")
        target = (
            f"whitelist/groups/{_comment(group, 80)}.yaml"
            if layer == "group"
            else f"whitelist/hosts/{_comment(host, 80)}.yaml"
        )
        lines += ["", f"  # for {target}"]
        for hidden in item.hides:
            lines.append(f"  # hides {_comment(hidden)}")
        body = yaml.safe_dump([item.rule], sort_keys=False, allow_unicode=False, width=float("inf"))
        lines += ["  " + line for line in body.rstrip("\n").split("\n")]
    text = "\n".join(lines) + "\n"
    if yaml.safe_load(text) != {"rules": [item.rule for item in accepted]}:
        raise ProposalFileError("the proposal file didn't read back as the accepted rules")
    directory = proposals_directory(home)
    if directory.is_symlink():
        raise ProposalFileError(f"{directory} is a link: proposals aren't written through one")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(directory, 0o700)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    safe_host = re.sub(r"[^A-Za-z0-9._-]", "_", host)
    for attempt in range(100):
        path = directory / f"{safe_host}-{stamp}{f'-{attempt + 1}' if attempt else ''}.yaml"
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(text)
        return path
    raise ProposalFileError("no free name for the proposal file")
