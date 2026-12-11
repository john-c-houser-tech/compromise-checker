"""Write checker/attack_techniques.json from MITRE's published ATT&CK data.

    python scripts/attack_names.py [--version 20.1] [--stix enterprise-attack-20.1.json]

Without --stix it downloads that version's enterprise data (about 55 MB) from MITRE's
attack-stix-data repository. It keeps only the techniques checker/attack.py names: ID, name (a
sub-technique's with its parent's, as ATT&CK shows it), tactics and platforms. It stops, writing
nothing, if one of them is missing, revoked or deprecated, and names what replaced it.

To move to a new ATT&CK release: run it with the new version, fix any ID it refuses, and read
the file's diff (plans/attack-ids-plan-2026-12-11.md)."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from checker import attack  # noqa: E402

SOURCE = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack-{}.json"
)
LIMIT = 200 * 1024 * 1024


def _external_id(item: dict) -> str | None:
    for reference in item.get("external_references", []):
        if reference.get("source_name") == "mitre-attack":
            return reference.get("external_id")
    return None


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
        if item.get("revoked") or item.get("x_mitre_deprecated"):
            instead = replaced.get(item["id"])
            problems.append(
                f"{technique} {item.get('name')} is "
                + ("revoked" if item.get("revoked") else "deprecated")
                + (f"; replaced by {instead}" if instead else "")
            )
            continue
        name = item["name"]
        if "." in technique:
            parent = patterns.get(technique.split(".")[0])
            if parent is not None:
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--version", default="20.1", help="the ATT&CK release, such as 20.1")
    parser.add_argument("--stix", type=Path, help="that release's enterprise data, already here")
    args = parser.parse_args()
    if args.stix:
        data = args.stix.read_bytes()
    else:
        url = SOURCE.format(args.version)
        with urllib.request.urlopen(url, timeout=120) as answer:  # noqa: S310 - https, fixed
            data = answer.read(LIMIT + 1)
        if len(data) > LIMIT:
            print(f"{url} is larger than {LIMIT} bytes", file=sys.stderr)
            return 1
    written, problems = techniques_from(json.loads(data), attack.all_ids())
    if problems:
        print("Nothing written. Fix these in checker/attack.py:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    out = {
        "attack_version": args.version,
        "source": SOURCE.format(args.version),
        "source_sha256": hashlib.sha256(data).hexdigest(),
        "techniques": written,
    }
    target = ROOT / "checker" / attack.NAMES_FILE
    target.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{target.relative_to(ROOT)}: {len(written)} techniques from ATT&CK v{args.version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
