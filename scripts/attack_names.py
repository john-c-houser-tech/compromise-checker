"""Write checker/packs/attack_techniques.json from MITRE's published ATT&CK data.

    python scripts/attack_names.py [--version 20.1] [--stix enterprise-attack-20.1.json]
    python scripts/attack_names.py --docs


Without --stix it downloads that version's enterprise data (about 55 MB) from MITRE's
attack-stix-data repository. It keeps every technique a Linux server's findings can show (one
that lists Linux, Containers, IaaS or PRE among its platforms and isn't revoked or deprecated),
which threat packs may name: ID, name (a sub-technique's with its parent's, as ATT&CK shows it),
tactics and platforms. It stops, writing nothing, if one checker/attack.py names is missing,
revoked, deprecated or not one of those, and names what replaced it.

It then writes the table of techniques in docs/checks.md; --docs writes only that, from the names
file there is, after a change to the mapping.

To move to a new ATT&CK release: run it with the new version, fix any ID it refuses, and read
the file's diff (plans/attack-ids-plan-2026-12-11.md)."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from checker import attack  # noqa: E402
from checker.packs.pull import opener  # noqa: E402

SOURCE = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack-{}.json"
)
LIMIT = 200 * 1024 * 1024
DOCS = ROOT / "docs" / "checks.md"


def docs_markers() -> str | None:
    """Why docs/checks.md has no place for the table, or None when it has."""
    text = DOCS.read_text(encoding="utf-8")
    if text.count(attack.DOCS_START) != 1 or text.count(attack.DOCS_END) != 1:
        return f"{DOCS.relative_to(ROOT)} needs each of the table's two marker lines once"
    if text.index(attack.DOCS_START) > text.index(attack.DOCS_END):
        return f"{DOCS.relative_to(ROOT)} has the table's marker lines the wrong way round"
    return None


def write_docs() -> None:
    """Put attack.docs_table() between its marker lines in docs/checks.md."""
    text = DOCS.read_text(encoding="utf-8")
    start = text.index(attack.DOCS_START)
    end = text.index(attack.DOCS_END) + len(attack.DOCS_END)
    DOCS.write_text(text[:start] + attack.docs_table() + text[end:], encoding="utf-8")
    print(f"{DOCS.relative_to(ROOT)}: the ATT&CK table written")


def _external_id(item: dict) -> str | None:
    for reference in item.get("external_references", []):
        if reference.get("source_name") == "mitre-attack":
            return reference.get("external_id")
    return None


def release_of(bundle: dict) -> str | None:
    """The ATT&CK release the data says it is."""
    for item in bundle.get("objects", []):
        if item.get("type") == "x-mitre-collection":
            return item.get("x_mitre_version")
    return None


def tactic_names(bundle: dict) -> dict[str, str]:
    """Each tactic's short name, as techniques list it, with the name ATT&CK shows."""
    return {
        item["x_mitre_shortname"]: item["name"]
        for item in bundle.get("objects", [])
        if item.get("type") == "x-mitre-tactic"
        and not item.get("revoked")
        and not item.get("x_mitre_deprecated")
    }


def _unusable(item: dict, replaced: dict[str, str]) -> str | None:
    if not (item.get("revoked") or item.get("x_mitre_deprecated")):
        return None
    instead = replaced.get(item["id"])
    return (
        f"{_external_id(item)} {item.get('name')} is "
        + ("revoked" if item.get("revoked") else "deprecated")
        + (f"; replaced by {instead}" if instead else "")
    )


def relevant(bundle: dict) -> set[str]:
    """Every current technique a Linux server's findings can show (attack.PLACES)."""
    return {
        technique
        for item in bundle.get("objects", [])
        if item.get("type") == "attack-pattern"
        and not item.get("revoked")
        and not item.get("x_mitre_deprecated")
        and set(item.get("x_mitre_platforms") or []) & attack.PLACES
        and (technique := _external_id(item))
    }


def techniques_from(bundle: dict, wanted: set[str]) -> tuple[dict[str, dict], list[str]]:
    """What the names file holds for `wanted`, and why any of them can't be used."""
    items = bundle.get("objects", [])
    by_ref = {item.get("id"): item for item in items}
    patterns = {}
    for item in items:
        if item.get("type") == "attack-pattern" and (technique := _external_id(item)):
            patterns.setdefault(technique, item)
    replaced = {}
    for item in items:
        if item.get("type") == "relationship" and item.get("relationship_type") == "revoked-by":
            target = by_ref.get(item.get("target_ref"), {})
            replaced[item.get("source_ref")] = f"{_external_id(target)} {target.get('name')}"
    written, problems = {}, []
    for technique in sorted(wanted):
        item = patterns.get(technique)
        if item is None:
            problems.append(f"{technique} isn't in this release")
            continue
        if problem := _unusable(item, replaced):
            problems.append(problem)
            continue
        name = item["name"]
        if "." in technique:
            parent = patterns.get(technique.split(".")[0])
            if parent is None:
                problems.append(f"{technique}'s parent isn't in this release")
                continue
            if problem := _unusable(parent, replaced):
                problems.append(f"{technique}'s parent {problem}")
                continue
            name = f"{parent['name']}: {name}"
        written[technique] = {
            "name": name,
            "tactics": [
                phase["phase_name"]
                for phase in item.get("kill_chain_phases", [])
                if phase.get("kill_chain_name") == "mitre-attack"
            ],
            "platforms": sorted(item.get("x_mitre_platforms", [])),
        }
    return written, problems


def _layout(out: dict) -> str:
    """The names file as JSON, one technique to a line: a new release's diff reads by them."""
    head = {k: v for k, v in out.items() if k != "techniques"}
    lines = json.dumps(head, indent=2, ensure_ascii=False)[:-2].splitlines()
    lines[-1] += ","
    lines.append('  "techniques": {')
    entries = [
        f"    {json.dumps(k)}: {json.dumps(v, ensure_ascii=False)}"
        for k, v in out["techniques"].items()
    ]
    lines.append(",\n".join(entries))
    lines += ["  }", "}"]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--version", default="20.1", help="the ATT&CK release, such as 20.1")
    parser.add_argument("--stix", type=Path, help="that release's enterprise data, already here")
    parser.add_argument("--docs", action="store_true", help="only write docs/checks.md's table")
    args = parser.parse_args()
    if docs_markers():
        print(f"Nothing written: {docs_markers()}", file=sys.stderr)
        return 1
    if args.docs:
        write_docs()
        return 0
    if args.stix:
        data = args.stix.read_bytes()
    else:
        url = SOURCE.format(args.version)
        with opener().open(url, timeout=120) as answer:  # HTTPS only, redirects too
            data = answer.read(LIMIT + 1)
        if len(data) > LIMIT:
            print(f"{url} is larger than {LIMIT} bytes", file=sys.stderr)
            return 1
    bundle = json.loads(data)
    usable = relevant(bundle)
    written, problems = techniques_from(bundle, attack.all_ids() | usable)
    problems += [
        f"{technique} isn't done on, or seen from, a Linux server (its platforms)"
        for technique in sorted(attack.all_ids() & set(written) - usable)
    ]
    if release_of(bundle) != args.version:
        problems.insert(0, f"the data is ATT&CK {release_of(bundle)}, not {args.version}")
    if problems:
        print("Nothing written. Fix these:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    out = {
        "attack_version": args.version,
        "source": SOURCE.format(args.version),
        "source_sha256": hashlib.sha256(data).hexdigest(),
        "tactics": tactic_names(bundle),
        "techniques": written,
    }
    target = ROOT / "checker" / "packs" / attack.NAMES_FILE
    target.write_text(_layout(out), encoding="utf-8")
    print(f"{target.relative_to(ROOT)}: {len(written)} techniques from ATT&CK v{args.version}")
    attack.names.cache_clear()
    write_docs()
    return 0


if __name__ == "__main__":
    sys.exit(main())
