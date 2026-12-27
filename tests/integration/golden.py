"""Golden reports (plan 2.1b): stored inputs of real analyses, and the
assessment they must produce, so any change to the checks, the ratios or
(later) the whitelists shows up as a diff in CI.

A case is what `analyze` reads for one bundle: its events and snapshot,
the snapshots of its previous bundle and its baseline, and the events of
earlier bundles. Cases come from throwaway servers (the detection proof's
`--golden DIR`), so nothing in them is about a real system; and because
the repository is public, every public address in them, the controller's
own above all, is replaced by a documentation address before they are
written, and the export fails if any public address survives in a form
it knows or if the replacement changed what the checks find. Cases hold
parsed events and snapshots, so they pin the checks and scoring, not the
parsers. Run `python scripts/update_golden.py` after a deliberate change
to write the new expectations and see what moved."""

from __future__ import annotations

import gzip
import ipaddress
import json
import re
from datetime import date
from pathlib import Path
from typing import Any

import yaml

from checker.analysis import load_events, load_official, parse_bundle, snapshot_of, store_parsed
from checker.assess import evaluate, exposure_records
from checker.baseline import changes, usable_bundles
from checker.checks import Context
from checker.events import Event
from checker.evidence import Store
from checker.snapshot import Snapshot, compare
from checker.whitelist import Layer, build

CASES = Path(__file__).resolve().parent.parent / "golden"
TEST_PACK = CASES / "test-pack.yaml"
CASE_FORMAT = 1
PRIOR = (0.02, "golden")
# Whitelist expiry is judged on this day, so the expectations don't change
# with the calendar.
TODAY = date(2026, 10, 28)
PROOF_WHITELIST = Path(__file__).resolve().parent / "proof-whitelist.yaml"


def proof_layers(host: str) -> list[list[Any]]:
    """The proofs' own whitelist as a case's host layer."""
    data = yaml.safe_load(PROOF_WHITELIST.read_text(encoding="utf-8"))
    return [[f"host {host}", "tests/integration/proof-whitelist.yaml", data]]


# --- Export ------------------------------------------------------------------------------


def export_case(
    store: Store,
    host: str,
    identity,
    recipients: list[str],
    bundle_id: str,
    name: str,
    protect: list[str],
    directory: Path = CASES,
    layers: list[list[Any]] | None = None,
    label: str | None = None,
) -> Path:
    """Write one case: the inputs `analyze` uses for this bundle, chosen the
    way `analyze` chooses them (baseline.changes), with every public
    address replaced. Fails if a protected address (the controller's, the
    server's) or any public address survives in any form, or if replacing
    them changed what the checks find. `label` names the host in the case when its name in
    the store would read as something else (Arch's proof host, "arch", is also its OS's id,
    which the advisor's redactor would then replace too). `layers` replaces the proofs' own
    whitelist as the case's whitelist (a proof that explains more of its setup); the bundle's
    stored PAM results (checker.official) go with it, as `analyze` would read them."""
    found = changes(store, host, identity, recipients, bundle_id)
    if any(c.newer for c in found.comparisons):
        raise ValueError(f"{name}: the baseline is newer than the bundle; not a useful case")
    target = store.bundle(bundle_id)
    previous = next((c.bundle_id for c in found.comparisons if c.label == "previous"), None)
    earlier = [r for r in usable_bundles(store, host) if r["started_at"] < target["started_at"]]
    no_baseline = (
        "this bundle is the baseline"
        if found.baseline_id == bundle_id and not found.first
        else "no baseline yet"
    )
    case: dict[str, Any] = {
        "format": CASE_FORMAT,
        "name": name,
        "host": label or host,
        "target": bundle_id,
        "previous": previous,
        "baseline": found.baseline_id,
        "no_baseline": no_baseline,
        "earlier": [r["id"] for r in earlier],
        "whitelist": layers if layers is not None else proof_layers(label or host),
        "started": {},
        "snapshots": {},
        "events": {},
    }
    official = load_official(store, target, identity)
    if official is not None:
        case["official"] = official
    for row in [*earlier, target]:
        case["started"][row["id"]] = row["started_at"]
        case["events"][row["id"]] = [e.as_dict() for e in _events(store, row, identity, recipients)]
    for wanted in {bundle_id, found.baseline_id, *([previous] if previous else [])}:
        case["snapshots"][wanted] = without_routes(
            snapshot_of(store, store.bundle(wanted), identity, recipients).as_dict()
        )
    real = json.dumps(case, sort_keys=True)
    text = scrub(real, protect)
    check_scrubbed(text, protect)
    if shape(run_case(json.loads(real))) != shape(run_case(json.loads(text))):
        raise ValueError(
            f"{name}: replacing the addresses changed what the checks find (a check that"
            " tells public addresses from others?); not a faithful case"
        )
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{name}.json.gz"
    path.write_bytes(gzip.compress(text.encode(), mtime=0))
    write_expected(path)
    return path


def shape(result: dict[str, Any]) -> list[tuple]:
    """What the checks found, apart from the address text in summaries."""
    return sorted(
        # A check's findings with and without a variant (#261's) sort together.
        (f["check"], f["band"], f["category"], f.get("variant") or "", f["ratio"])
        for f in result["findings"]
    ) + [("probability", result["score"]["probability"])]


def _events(store, row, identity, recipients) -> list[Event]:
    parsed = load_events(store, row, identity)
    if parsed is None:
        parsed = parse_bundle(row, identity)
        store_parsed(store, row, recipients, parsed)
    return parsed.events


# An IPv4 address: a following ":" is allowed (address:port).
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d]|\.\d)")
# IPv6 candidates (validated by ipaddress): hex groups and colons, any case,
# compressed or not, possibly ending in an IPv4 address.
_IPV6 = re.compile(
    r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{1,4})?(?![\w:.])"
)


def _public(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        address = ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return None
    if not address.is_global:
        return None
    if address.version == 6:
        # "::1:323" is chrony's loopback listener written as address:port,
        # not a public address; a public address with a port stays public.
        head, _, port = text.rpartition(":")
        if port.isdigit() and int(port) <= 65535 and _parses_not_global(head):
            return None
    return address


def _parses_not_global(text: str) -> bool:
    try:
        return not ipaddress.ip_address(text).is_global
    except ValueError:
        return False


def _dashed(address: str) -> str:
    return address.replace(".", "-").replace(":", "-")


def _hex_forms(address: str) -> list[str]:
    """How /proc/net writes an address: IPv4 as one word, IPv6 as four, each byte-swapped."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return []
    packed = parsed.packed
    if parsed.version == 4:
        return [packed.hex(), packed[::-1].hex()]
    words = [packed[i : i + 4] for i in range(0, 16, 4)]
    return [packed.hex(), "".join(w[::-1].hex() for w in words)]


def _documentation_ipv4(n: int) -> str:
    """The nth stand-in address. A server on the internet logs hundreds of strangers' addresses:
    past the three documentation networks (758), the last network's are used again, since an
    address outside them wouldn't read as public, or be one at all (2026-12-26)."""
    if n < 250:
        return f"203.0.113.{n + 1}"
    if n < 504:
        return f"198.51.100.{n - 249}"
    return f"192.0.2.{(n - 504) % 254 + 1}"


def scrub(text: str, protect: list[str]) -> str:
    """Every public IPv4 and IPv6 address anywhere in the text (values, log
    lines, settings, address:port), and the protected ones, replaced by a
    documentation address, consistently (the same address always becomes
    the same documentation one, so the case still links it across events
    and snapshots), also in a reverse-DNS name's dashed form. Version
    numbers that happen to parse as public addresses are replaced too:
    leaking nothing matters more than keeping them."""
    found: dict[str, ipaddress.IPv4Address | ipaddress.IPv6Address] = {}
    for token in _IPV4.findall(text) + _IPV6.findall(text) + list(protect):
        if (address := _public(token)) is not None:
            found[token] = address
    # The protected ones first, so theirs are never used again for a stranger: the controller's
    # login mustn't read as the end of someone's password guessing.
    first = {str(a) for a in map(_public, protect) if a is not None}
    canonical = sorted(
        {str(a) for a in found.values()}, key=lambda a: (":" in a, a not in first, a)
    )
    fakes: dict[str, str] = {}
    v4 = v6 = 0
    for address in canonical:
        if ":" in address:
            v6 += 1
            fakes[address] = f"2001:db8::{v6:x}"
        else:
            fakes[address] = _documentation_ipv4(v4)
            v4 += 1
    for token in sorted(found, key=len, reverse=True):
        fake = fakes[str(found[token])]
        pattern = _IPV6.pattern if ":" in token else _IPV4.pattern
        text = re.sub(
            pattern, lambda m, t=token, f=fake: f if m.group(0) == t else m.group(0), text
        )
        dashed = _dashed(token)
        text = re.sub(rf"(?<![\d])(?<!\d-){re.escape(dashed)}(?![\d])(?!-\d)", _dashed(fake), text)
        # As /proc/net writes it (either byte order), in either letter case, kept as found.
        for real, fake_hex in zip(_hex_forms(token), _hex_forms(fake), strict=True):
            text = re.sub(
                rf"(?<![0-9A-Fa-f]){real}(?![0-9A-Fa-f])",
                lambda m, f=fake_hex: f.upper() if m.group(0).isupper() else f,
                text,
                flags=re.I,
            )
    return text


def without_routes(snapshot: dict[str, Any]) -> dict[str, Any]:
    """A snapshot without its route tables' lines: no check reads them, and they hold the
    server's own addresses, its gateway and its networks in /proc/net hex."""
    for table in (snapshot.get("live") or {}).get("routes") or []:
        table["lines"] = []
    return snapshot


def _forms(address: str) -> list[str]:
    return [f for f in (address, _dashed(address), *_hex_forms(address)) if f]


def _masked(text: str, addresses: list[str]) -> str:
    """The text with every form of these addresses, in any case, replaced."""
    forms = sorted({f for a in addresses for f in _forms(a)}, key=len, reverse=True)
    if not forms:
        return text
    return re.compile("|".join(map(re.escape, forms)), re.I).sub("<protected>", text)


def _where(text: str, addresses: list[str]) -> str:
    """The text around the first surviving address, with every form of every address masked
    first (so a window's edge can't cut one in half), to say where it is without saying it."""
    masked = _masked(text, addresses)
    at = masked.find("<protected>")
    return repr(masked[max(0, at - 80) : at + 60])


def check_scrubbed(text: str, protect: list[str]) -> None:
    """The post-condition: no public address in any form we know of, and
    no protected one, plain, dashed or in /proc/net hex. What it raises says where, never the
    address: it may be printed and kept."""
    left = sorted({t for t in _IPV4.findall(text) + _IPV6.findall(text) if _public(t) is not None})
    if left:
        raise ValueError(
            f"{len(left)} public address(es) survived scrubbing, the first in:"
            f" {_where(text, [*protect, *left])}"
        )
    upper = text.upper()
    for address in protect:
        for kind, form in zip(("plain", "dashed", "/proc/net hex", "/proc/net hex"),
                              _forms(address), strict=False):  # fmt: skip
            if form.upper() in upper:
                raise ValueError(
                    f"a protected address survived scrubbing ({kind} form) in:"
                    f" {_where(text, protect)}"
                )


# --- Running -----------------------------------------------------------------------------


def load_case(path: Path) -> dict[str, Any]:
    case = json.loads(gzip.decompress(path.read_bytes()))
    if case.get("format") != CASE_FORMAT:
        raise ValueError(f"{path.name}: case format {case.get('format')}, not {CASE_FORMAT}")
    return case


def golden_pack():
    """The made-up threat pack the cases are also analysed with (plan 4.6)."""
    from checker.packs.format import read

    return read(TEST_PACK.read_bytes())


def run_case(case: dict[str, Any], packs: list[Any] = ()) -> dict[str, Any]:
    """What `analyze` would make of the case's bundle, with these threat
    packs in force: the same comparisons and context, through the same
    `evaluate`."""
    target, previous, baseline = case["target"], case["previous"], case["baseline"]
    snapshots = {k: Snapshot.from_dict(v) for k, v in case["snapshots"].items()}
    events = {k: [Event(**e) for e in v] for k, v in case["events"].items()}
    snapshot = snapshots[target]
    since_previous = compare(snapshots[previous], snapshot) if previous else None
    if baseline == target:
        since_baseline = None
    elif baseline == previous:
        since_baseline = since_previous
    else:
        since_baseline = compare(snapshots[baseline], snapshot)
    no_baseline = case["no_baseline"]
    context = Context(
        host=case["host"],
        bundle_id=target,
        events=events[target],
        snapshot=snapshot,
        baseline_id=baseline,
        since_baseline=since_baseline,
        since_previous=since_previous,
        earlier_events=lambda: [events[i] for i in case["earlier"]],
        baseline_events=lambda: events[baseline] if since_baseline is not None else [],
        previous_time=case["started"][previous] if previous else None,
        no_baseline=no_baseline,
        previous_snapshot=snapshots[previous] if previous else None,
        baseline_time=case["started"][baseline] if since_baseline is not None else None,
        baseline_snapshot=snapshots[baseline] if since_baseline is not None else None,
        packs=list(packs),
        collected_at=case["started"][target],
        official=case.get("official"),
        # Only a case built to be shaped like a server (tests/test_first_check_shape.py)
        # names the account it was collected as; proof cases leave it out.
        scanner=case.get("scanner"),
        scanner_new=case.get("scanner_new", False),
    )
    whitelist = build(
        [
            (label, file, Layer.model_validate(data))
            for label, file, data in case.get("whitelist", [])
        ]
    )
    findings, ran, scored, applied = evaluate(context, PRIOR, whitelist, TODAY)
    result = {"findings": findings, "checks": ran, "score": scored, "whitelist": applied}
    if packs:
        result["gaps"] = context.gaps  # what the packs couldn't judge is part of what they say
        result["exposures"] = exposure_records(context.exposures)
    return result


def expected_path(case_path: Path) -> Path:
    return case_path.with_name(case_path.name.removesuffix(".json.gz") + ".expected.json")


def pack_expected_path(case_path: Path) -> Path:
    return case_path.with_name(case_path.name.removesuffix(".json.gz") + ".pack.expected.json")


def write_expected(case_path: Path) -> dict[str, Any]:
    case = load_case(case_path)
    result = run_case(case)
    expected_path(case_path).write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
    with_pack = run_case(case, [golden_pack()])
    pack_expected_path(case_path).write_text(json.dumps(with_pack, indent=1, sort_keys=True) + "\n")
    for mode in ADVISOR_MODES:
        advisor_path(case_path, mode).write_text(advisor_text(case, result, mode))
    return result


# What the advisor would be sent for the case (Phase 3, PR 3.1): any change
# to the request shows up as a diff, like a change to the findings.
ADVISOR_MODES = ("pseudonymize", "strict")


def advisor_path(case_path: Path, mode: str) -> Path:
    return case_path.with_name(case_path.name.removesuffix(".json.gz") + f".advisor-{mode}.json")


def advisor_text(case: dict[str, Any], result: dict[str, Any], mode: str) -> str:
    from checker.advisor.case import build_case, known_identifiers, redact

    target = case["target"]
    snapshots = {k: Snapshot.from_dict(v) for k, v in case["snapshots"].items()}
    events = [Event(**e) for e in case["events"][target]]
    built = build_case(case["host"], result, events, snapshots[target], snapshots)
    known = known_identifiers(
        case["host"], snapshots[target], result["findings"], events, result["score"]["chains"]
    )
    payload, _ = redact(built, mode, known, tag="0000")  # fixed, so the file is stable
    return json.dumps(payload, indent=1, ensure_ascii=False) + "\n"


def cases() -> list[Path]:
    return sorted(CASES.glob("*.json.gz"))


def orphans() -> list[Path]:
    """Expectations whose case is gone."""
    have = {expected_path(p) for p in cases()} | {pack_expected_path(p) for p in cases()}
    have |= {advisor_path(p, mode) for p in cases() for mode in ADVISOR_MODES}
    stored = [*CASES.glob("*.expected.json"), *CASES.glob("*.advisor-*.json")]
    return [p for p in sorted(stored) if p not in have]
