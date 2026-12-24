"""`.github/scripts/audit-actions.sh`, with a stand-in for `gh`: nothing is sent to GitHub."""

import json
import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parent.parent / ".github" / "scripts" / "audit-actions.sh"
HASH = "0123456789abcdef0123456789abcdef01234567"
CLEAN = "No security advisories for the pinned GitHub Actions.\n"
UNCHECKED = "Some pinned GitHub Actions couldn't be checked:\n"

# Writes each call down on a line, fails while the `failures` file holds lines, and otherwise
# runs the script's own --jq on the reply for the address or name asked about.
GH = r"""#!/usr/bin/env bash
printf '%s\n' "${*//$'\n'/ }" >> "$FOLDER/calls"
for word in "$@"; do
    case $word in repos/* | affects=*) asked=${word//\//_} ;; esac
done
if [ -s "$FOLDER/failures" ] && [[ $asked == $(head -n 1 "$FOLDER/failures") ]]; then
    sed -i 1d "$FOLDER/failures"
    echo '{"message": "a problem"}'
    exit 1
fi
[ -f "$FOLDER/$asked" ] || asked=nothing
jq -r "${@: -1}" "$FOLDER/$asked"
"""

QUESTIONS = [
    "repos_actions_checkout_commits_refs_tags_v7.0.1",
    "affects=actions_checkout",
    "affects=actions_checkout@7.0.1",
]


def pin(action: str, version: str = "v7.0.1", dash: str = "- ") -> str:
    return f"{dash}uses: {action}@{HASH}  # {version}"


def advisory(name: str, withdrawn: str | None = None) -> dict:
    return {
        "ghsa_id": f"GHSA-{name}",
        "severity": "high",
        "html_url": f"https://example.com/{name}",
        "withdrawn_at": withdrawn,
        "vulnerabilities": [],
    }


class GitHub:
    def __init__(self, folder: Path):
        self.folder = folder
        (folder / "workflows").mkdir()
        (folder / "gh").write_text(GH)
        (folder / "gh").chmod(0o700)
        self.reply("nothing", [])
        self.is_at("actions/checkout", "v7.0.1")

    def reply(self, asked: str, reply: object) -> None:
        (self.folder / asked.replace("/", "_")).write_text(json.dumps(reply))

    def is_at(self, repository: str, tag: str) -> None:
        self.reply(f"repos/{repository}/commits/refs/tags/{tag}", {"sha": HASH})

    def failing(self, *asked: str) -> None:
        (self.folder / "failures").write_text("".join(f"{a}\n" for a in asked))

    def calls(self) -> list[str]:
        return (self.folder / "calls").read_text().splitlines()

    def audit(self, *lines: str) -> tuple[int, str]:
        workflow = "".join(f"      {x}\n" for x in lines)
        (self.folder / "workflows" / "ci.yml").write_text(workflow, errors="surrogateescape")
        env = {
            **os.environ,
            "PATH": f"{self.folder}:{os.environ['PATH']}",
            "FOLDER": str(self.folder),
            "AUDIT_RETRY_SECONDS": "0",
            "LC_ALL": "C.UTF-8",
        }
        done = subprocess.run(
            [str(SCRIPT), str(self.folder / "workflows")],
            env=env,
            capture_output=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=30,
        )
        return done.returncode, done.stdout


@pytest.fixture
def github(tmp_path):
    return GitHub(tmp_path)


def test_no_advisories_passes(github):
    assert github.audit(pin("actions/checkout")) == (0, CLEAN)
    commit, name, version = github.calls()
    assert commit.startswith("api --method GET repos/actions/checkout/commits/refs/tags/v7.0.1 ")
    asked = "api --method GET /advisories -f ecosystem=actions -f per_page=100 -f affects="
    assert name.startswith(f"{asked}actions/checkout ")
    assert version.startswith(f"{asked}actions/checkout@7.0.1 ")


def test_an_advisory_is_reported_once_under_the_actions_repository(github):
    github.is_at("owner/scan", "2.1.0")
    withdrawn = advisory("b", withdrawn="2026-01-01T00:00:00Z")
    github.reply("affects=owner/scan@2.1.0", [advisory("a"), withdrawn])
    assert github.audit(pin("owner/scan/init", "2.1.0"), pin("owner/scan/upload", "2.1.0")) == (
        1,
        "Found 1 security advisory affecting the pinned GitHub Actions:\n"
        "owner/scan 2.1.0: GHSA-a (high) https://example.com/a\n",
    )


def test_a_name_in_other_capitals_is_looked_up_in_the_lists_own_spelling(github):
    """With a version, GitHub's list only answers to its own spelling of the name."""
    github.is_at("azure/setup", "v1.0.0")
    names = [{"package": {"name": "Azure/setup"}}, {"package": {"name": "Azure/other"}}]
    github.reply("affects=azure/setup", [{"vulnerabilities": names}])
    github.reply("affects=Azure/setup@1.0.0", [advisory("a")])
    github.reply("affects=Azure/other@1.0.0", [advisory("other")])
    status, output = github.audit(pin("azure/setup", "v1.0.0"))
    assert status == 1
    assert "azure/setup v1.0.0: GHSA-a (high)" in output
    assert "GHSA-other" not in output


def test_a_hash_that_is_not_its_versions_is_reported(github):
    github.reply("repos/actions/checkout/commits/refs/tags/v7.0.1", {"sha": "another"})
    status, output = github.audit(pin("actions/checkout"))
    assert status == 2
    assert f"the hash {HASH} isn't v7.0.1, which is another" in output


@pytest.mark.parametrize("question", QUESTIONS)
def test_a_failed_try_is_retried_and_its_reply_is_not_an_answer(github, question):
    github.failing(question, question)
    assert github.audit(pin("actions/checkout")) == (0, CLEAN)
    assert len(github.calls()) == 5


@pytest.mark.parametrize("question", QUESTIONS)
def test_no_answer_is_not_a_pass(github, question):
    github.failing(question, question, question)
    status, output = github.audit(pin("actions/checkout"))
    assert status == 2
    assert output.startswith(f"{UNCHECKED}actions/checkout: GitHub")


def test_an_advisory_is_still_reported_when_another_lookup_fails(github):
    github.reply("affects=actions/checkout@7.0.1", [advisory("a")])
    github.is_at("owner/later", "v1.0.0")
    github.failing(*["affects=owner_later"] * 3)
    status, output = github.audit(pin("actions/checkout"), pin("owner/later", "v1.0.0"))
    assert status == 1
    assert "GHSA-a" in output
    assert "owner/later: GitHub's advisory list didn't answer" in output


@pytest.mark.parametrize(
    "line",
    [
        "- uses: a/b@v6",
        f"- uses: a/b@{HASH}",
        f"- uses: a/b@{HASH}  # v6",
        "- uses: a/b@0123456  # v6.1.0",
        f"- uses: a/b@main  # uses: a/c@{HASH}  # v1.0.0",
        "- { name: x, uses: a/b@v6 }",
        '- "uses": a/b@v6',
        "- uses : a/b@v6",
        "- uses:",
        "- uses: ./.github/actions/x",
        "- uses: a/b@main  # caf\udce9",  # a stray byte, 0xE9
    ],
)
def test_an_action_that_cannot_be_read_is_not_a_pass(github, line):
    status, output = github.audit(pin("actions/checkout"), line)
    assert status == 2
    assert line in output


def test_every_workflow_and_step_is_read_but_comments_are_not(github):
    github.is_at("owner/named", "v1.0.0")
    (github.folder / "workflows" / "other.yaml").write_text(pin("owner/named", "v1.0.0", dash="  "))
    assert github.audit(pin("actions/checkout"), "# uses: a/b@v6")[0] == 0
    assert any("affects=owner/named@1.0.0" in call for call in github.calls())


def test_an_action_after_a_carriage_return_is_read(github):
    """YAML ends a comment at a lone carriage return too."""
    status, output = github.audit(pin("actions/checkout") + "\r", "# note\r- uses: a/b@v6")
    assert status == 2
    assert output == f"{UNCHECKED}no commit hash with its full version in: - uses: a/b@v6\n"


def test_a_folder_with_no_actions_is_not_a_pass(github):
    assert github.audit()[0] == 2
