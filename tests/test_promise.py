"""What 1.0.0 promises (John, 2026-12-26): in every 1.x, scripts built on the commands and the JSON
report keep working, and settings, whitelists and threat packs keep being read.

tests/promise/ lists the names those use, one a line, and has an example of each file. A test here
fails when a name goes away, when more is asked of what people already have, or when an example
isn't read any more. A new name fails too, until it's listed:

    python tests/test_promise.py

adds what's new. It never drops a name, and writes nothing while something is broken. The JSON
report's list, report.txt, is written by hand. From 1.0.0 on, a name can only go in 2.0, after the
changelog of an earlier release has said so.

What a name does isn't covered, nor a stricter rule on a value the examples don't have."""

from __future__ import annotations

import argparse
import re
import sys
from itertools import combinations
from pathlib import Path

import pytest
import yaml

if __name__ == "__main__":  # this checkout's code, in a worktree too
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from checker import cli
from checker.checks import BANDS, CATEGORIES, load_checks
from checker.correlate import EVENT_TYPES
from checker.evidence import Config
from checker.inventory import Inventory
from checker.packs.format import Pack
from checker.settings import SETTABLE
from checker.snapshot import SECTIONS
from checker.whitelist import Layer

ROOT = Path(__file__).resolve().parents[1]
PROMISE = ROOT / "tests" / "promise"
INTERNAL = {"--from-web-page"}  # how the web interface runs a command, not for people
# Lines that ask something of people: one may go away, and a new one can break what they have.
REQUIRED, ONE_OF, APART = "required: ", "needs one of: ", "not together: "
ASKS = (REQUIRED, ONE_OF, APART)
VALUE = " takes a value"


def command_lines(parser: argparse.ArgumentParser, name: str = "checker") -> set[str]:
    """Each command, option and argument, and each choice one offers. An argument goes by its place,
    since its name is only shown. One that help doesn't show counts too: that's how an old name is
    kept working."""
    found = {name}
    places: dict[int, str] = {}
    for action in parser._actions:
        if INTERNAL & set(action.option_strings):
            continue
        if isinstance(action, argparse._SubParsersAction):
            for command, below in action.choices.items():
                found |= command_lines(below, f"{name} {command}")
            continue
        if not action.option_strings:
            places[id(action)] = f"argument-{len(places) + 1}"
        shown = [f"{name} {o}" for o in action.option_strings or [places[id(action)]]]
        for one in shown:
            found.add(one)
            found |= {f"{one} = {choice}" for choice in action.choices or ()}
            if action.option_strings and action.nargs != 0:
                found.add(f"{one}{VALUE}")
            if action.nargs in ("*", "+") or isinstance(action, argparse._AppendAction):
                found.add(f"{one} takes several")
        if action.required:
            found.add(f"{REQUIRED}{shown[-1]}")
    for group in parser._mutually_exclusive_groups:
        members = sorted(
            a.option_strings[-1] if a.option_strings else places[id(a)]
            for a in group._group_actions
            if not INTERNAL & set(a.option_strings)
        )
        found |= {f"{APART}{name}: {a} | {b}" for a, b in combinations(members, 2)}
        if group.required:
            found.add(f"{ONE_OF}{name}: {' | '.join(members)}")
    return found


def file_lines(model, name: str) -> set[str]:
    """Each setting of a file people write, by its path, and each value one of a few can have."""
    schema = model.model_json_schema(by_alias=True)
    found = {name}

    def walk(node: dict, path: str, inside: frozenset) -> None:
        if "$ref" in node:
            model_name = node["$ref"].rsplit("/", 1)[-1]
            if model_name not in inside:
                walk(schema["$defs"][model_name], path, inside | {model_name})
            return
        for way in ("anyOf", "allOf", "oneOf"):
            for one in node.get(way, []):
                walk(one, path, inside)
        for value in [*node.get("enum", []), *([node["const"]] if "const" in node else [])]:
            found.add(f"{path} = {value}")
        for key, below in node.get("properties", {}).items():
            here = f"{path}.{key}"
            found.add(here)
            if key in node.get("required", []):
                found.add(f"{REQUIRED}{here}")
            walk(below, here, inside)
        if isinstance(node.get("items"), dict):
            walk(node["items"], f"{path}[]", inside)
        if isinstance(node.get("additionalProperties"), dict):
            walk(node["additionalProperties"], f"{path}.*", inside)

    walk(schema, name, frozenset())
    return found


def names() -> set[str]:
    """What rules, packs, settings and scripts name, that the files' own shapes don't show."""
    found = {f"finding band {band}" for band in BANDS}
    found |= {f"finding category {category}" for category in CATEGORIES}
    found |= {f"setting {key}" for key in SETTABLE}  # `checker config set`
    found |= {f"profile {path.stem}" for path in (ROOT / "checker" / "profiles").glob("*.yaml")}
    found |= {f"event {type_}" for type_ in EVENT_TYPES}
    found |= {f"snapshot section {section}" for section in SECTIONS}
    for check in load_checks().values():
        found.add(f"check {check.id}")
        found |= {f"check {check.id} {variant}" for variant in check.variants}
    return found


KEPT = {
    "commands": lambda: command_lines(cli.build_parser()),
    "files": lambda: (
        file_lines(Config, "config.yaml")
        | file_lines(Inventory, "hosts.yaml")
        | file_lines(Layer, "whitelist")
        | file_lines(Pack, "pack")
    ),
    "names": names,
}


def listed(name: str) -> set[str]:
    path = PROMISE / f"{name}.txt"
    return set(path.read_text("utf-8").splitlines()) if path.exists() else set()


def broken(before: set[str], now: set[str]) -> set[str]:
    """What people have that wouldn't work any more. In a command or a part of a file that is itself
    new, nothing they have can be affected."""
    found = {f"gone: {line}" for line in before - now if not line.startswith(ASKS)}
    for line in now - before:
        asks = next((a for a in ASKS if line.startswith(a)), "")
        rest = line.removeprefix(asks)
        if asks == REQUIRED:
            parent = re.split(r"[ .][^ .]+$", rest)[0]
            while parent.endswith(("[]", ".*")):
                parent = parent[:-2]
            if parent in before:
                found.add(line)
        elif asks:
            command, members = rest.split(": ")
            members = set(members.split(" | "))
            if asks == APART:
                if all(f"{command} {m}" in before for m in members):
                    found.add(line)
            elif command in before and not any(
                set(old.removeprefix(f"{ONE_OF}{command}: ").split(" | ")) <= members
                for old in before
                if old.startswith(f"{ONE_OF}{command}: ")
            ):
                found.add(line)
        elif line.endswith(VALUE) and line.removesuffix(VALUE) in before:
            found.add(f"didn't take a value: {line}")
        elif " = " in line:
            of = line.split(" = ")[0]
            if of in before and not any(old.startswith(f"{of} = ") for old in before):
                found.add(f"took any value, or is now said to be one of a few: {line}")
    return found


@pytest.mark.parametrize("name", KEPT)
def test_nothing_people_build_on_goes_away(name):
    before, now = listed(name), KEPT[name]()
    assert not broken(before, now), "this would stop what people have from working"
    assert now == before, "list what's new: python tests/test_promise.py"


@pytest.mark.parametrize(
    ("name", "model"),
    [("config", Config), ("hosts", Inventory), ("whitelist", Layer), ("pack", Pack)],
)
def test_the_example_of_each_file_is_still_read(name, model):
    """The examples only ever gain lines: they stand for files people have. They catch a stricter
    rule on a value, which the lists of names can't."""
    model.model_validate(yaml.safe_load((PROMISE / f"{name}.yaml").read_text("utf-8")))


BEFORE = set(
    """\
checker run
checker run --all
checker run --group
checker run --group takes a value
checker run --colour
checker run --colour = red
needs one of: checker run: --all | web
pack
pack.exposure
pack.exposure.packages
pack.fields
pack.title
required: pack.title""".splitlines()
)


@pytest.mark.parametrize(
    "line",
    [
        "required: checker run --all",
        "required: checker run --why",
        "required: pack.licence",
        "required: pack.exposure.packages[].release",
        "required: pack.fields.*.equals",
        "not together: checker run: --all | --group",
        "needs one of: checker run: --group | --why",
        "checker run --all takes a value",
        "checker run --group = web",
        "pack.title = one",
    ],
)
def test_asking_more_of_what_people_have_is_a_break(line):
    assert broken(BEFORE, BEFORE | {line})


def test_new_things_and_asking_less_are_not():
    new = set(
        """\
checker undo
required: checker undo argument-1
needs one of: checker undo: -a | -b
checker run --why
checker run --why takes a value
checker run --why = a
not together: checker run: --all | --why
checker run --colour = blue
needs one of: checker run: --all | --why | web
pack.signs
required: pack.signs[].id""".splitlines()
    )
    assert not broken(BEFORE, (BEFORE | new) - {"required: pack.title"})
    assert broken(BEFORE, BEFORE - {"checker run --all"}) == {"gone: checker run --all"}


def main() -> int:
    wrong = {name: broken(listed(name), find()) for name, find in KEPT.items() if listed(name)}
    if any(wrong.values()):
        for name, lines in wrong.items():
            for line in sorted(lines):
                print(f"{name}: {line}")
        print("Nothing written: this would stop what people have from working.")
        return 1
    for name, find in KEPT.items():
        before, now = listed(name), find()
        (PROMISE / f"{name}.txt").write_text("\n".join(sorted(now)) + "\n", "utf-8")
        print(f"{name}.txt: {len(now - before)} new")
    return 0


if __name__ == "__main__":
    sys.exit(main())
