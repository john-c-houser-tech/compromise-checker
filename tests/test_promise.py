"""What 1.0.0 promises (John, 2026-12-26): in every 1.x, scripts built on the commands and the JSON
report keep working, and settings, whitelists and threat packs keep being read.

tests/promise/ lists those names, one a line; the JSON report's are checked in test_report.py. A
name that goes away fails here, and so does something newly required of what's listed. A new name
fails too, until it's listed:

    python tests/test_promise.py

adds what's new and never takes a line away. From 1.0.0 on, a line can only go in 2.0, after the
changelog of an earlier release has said so."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import pytest

from checker import cli
from checker.checks import load_checks
from checker.evidence import Config
from checker.inventory import Inventory
from checker.packs.format import Pack
from checker.whitelist import Layer

PROMISE = Path(__file__).parent / "promise"
REQUIRED = "required: "
INTERNAL = {"--from-web-page"}  # how the web interface runs a command, not for people


def command_lines(parser: argparse.ArgumentParser, name: str = "checker") -> set[str]:
    """Each command, option and argument, and each choice one offers. An argument goes by its place,
    since its name is only shown; an option that help doesn't show isn't for people's scripts."""
    found = {name}
    place = 0
    for action in parser._actions:
        if action.help == argparse.SUPPRESS or INTERNAL & set(action.option_strings):
            continue
        if isinstance(action, argparse._SubParsersAction):
            for command, below in action.choices.items():
                found |= command_lines(below, f"{name} {command}")
            continue
        if action.option_strings:
            shown = [f"{name} {option}" for option in action.option_strings]
        else:
            place += 1
            shown = [f"{name} argument-{place}"]
        for one in shown:
            found.add(one)
            found |= {f"{one} = {choice}" for choice in action.choices or ()}
            if action.option_strings and action.nargs != 0:
                found.add(f"{one} takes a value")
            if action.nargs in ("*", "+") or isinstance(action, argparse._AppendAction):
                found.add(f"{one} takes several")
        if action.required:
            found.add(f"{REQUIRED}{shown[-1]}")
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


def commands() -> set[str]:
    return command_lines(cli.build_parser())


def files() -> set[str]:
    return (
        file_lines(Config, "config.yaml")
        | file_lines(Inventory, "hosts.yaml")
        | file_lines(Layer, "whitelist")
        | file_lines(Pack, "pack")
    )


def checks() -> set[str]:
    """What a whitelist rule, or a rule on the JSON report, names a finding by."""
    found = set()
    for check in load_checks().values():
        found.add(check.id)
        found |= {f"{check.id} {variant}" for variant in check.variants}
    return found


KEPT = {"commands": commands, "files": files, "checks": checks}


def listed(name: str) -> set[str]:
    return set((PROMISE / f"{name}.txt").read_text("utf-8").splitlines())


def newly_required(before: set[str], now: set[str]) -> set[str]:
    """What's required now, and wasn't, of a command or a part of a file that was already there.
    Nothing written so far uses one that is itself new, so there it's fine."""
    broken = set()
    for line in now - before:
        if line.startswith(REQUIRED):
            of = re.split(r"[ .][^ .]+$", line.removeprefix(REQUIRED))[0].removesuffix("[]")
            if of in before:
                broken.add(line)
    return broken


@pytest.mark.parametrize("name", KEPT)
def test_nothing_people_build_on_goes_away(name):
    before, now = listed(name), KEPT[name]()
    gone = {line for line in before - now if not line.startswith(REQUIRED)}
    assert not gone, "what people's scripts and files use has to stay: see this file's top"
    assert not newly_required(before, now), "this would stop what people have from working"
    assert now == before, "list what's new: python tests/test_promise.py"


def test_a_new_requirement_counts_only_against_what_was_there():
    before = {"checker run", "checker run --all", "pack", "pack.exposure", "pack.exposure.packages"}
    broken = {
        "required: checker run --all",  # was a choice
        "required: checker run --why",
        "required: pack.licence",
        "required: pack.exposure.packages[].release",
    }
    fine = {"checker undo", "required: checker undo argument-1", "required: pack.signs[].id"}
    assert newly_required(before, before | broken | fine) == broken


if __name__ == "__main__":
    for name, find in KEPT.items():
        path = PROMISE / f"{name}.txt"
        before = listed(name) if path.exists() else set()
        now = find()
        stays = {n for n in before if not n.startswith(REQUIRED) or n in now}
        path.write_text("\n".join(sorted(stays | now)) + "\n", "utf-8")
        print(f"{path.name}: {len(now - before)} new")
