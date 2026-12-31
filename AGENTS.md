# AGENTS.md — Compromise Checker

Instructions for coding agents (OpenCode and others) working in this
repository. Read them before making changes.

## What this project is

An agentless, read-only compromise checker for RHEL 9+, Ubuntu 22.04+, Arch Linux and Omarchy
servers. Answers one question: has this server been broken into? Not a
vulnerability scanner or patching tool. AGPL-3.0. What 1.0.0
promises is in README.md, "What you can count on". The
controller needs Python 3.12 or later; the collector runs on the server's own
Python (see below).

## Commands you can run

- Lint: `ruff check .` · Format check: `ruff format --check .`
- Tests: `pytest -n auto` (every core, as CI does). `pytest` for a single
  pass. Lint + format + tests all must pass before a change is considered
  done.
- Full bar: `ruff check . && ruff format --check . && pytest -n auto`

## Names that have to stay

`tests/promise/` lists the commands, options, settings, whitelist and threat pack
fields, check names and JSON report fields that people's scripts and files use,
with an example of each file. Don't rename or drop one, ask more of what people
already have, or edit those lists or examples to make a change work: keep the old
name working beside the new one, or ask the maintainer. A new name gets listed
with `python tests/test_promise.py`; a new JSON report field is added to
`report.txt` by hand.

## Where work goes

- Branch from `dev`; open pull requests against `dev`. The maintainer alone
  merges `dev` into `main`, and releases from `main`. Never push to `main` or
  force-push.
- Stage files by name (`git add <path>`), never `git add -A` or `git add .`:
  the tree may hold untracked drafts that aren't part of the change.
- One logical change per pull request. Its description says what changed,
  why, the maintainer's decision it carries out (with the date), and what the
  reviews found and how each point was fixed.
- If something is merged straight into `main`, merge `main` back into `dev`
  afterwards, so new branches start with it.

## Decisions and reviews

- Design, band, scope and wording decisions are the maintainer's. When a
  change needs one, stop and ask, one question at a time, with a
  recommendation. Don't pick for them, and don't re-open a settled one.
- Record each decision where the work is planned: the dated plan in
  `plans/` (its decisions and "as built" notes), with the date in code
  comments too ("John, 2026-11-29").
- Every code pull request gets independent reviews before the maintainer
  merges it: at least two, and a re-review after substantial fixes. Give
  reviewers the code, not the author's conclusions. Fix what they find in the
  same pull request, with tests.

## Hard rules (do not break)

- The **collector** (`checker/collector/collector.py`) must stay
  **Python 3.9 compatible and standard-library only**, because it runs on the
  target's own Python. Its tests run under each supported distribution's
  system Python in CI (`tests/collector/`). No third-party imports there.
- The collector **writes nothing** to the target server. The proof is
  `tests/integration/readonly_proof.py`. Any change that could write needs an
  explicit, stated permission in the security and privacy policy
  (`docs/security-and-privacy-policy.md`).
- Findings are evidence-backed. A new check, or a new kind (variant) of one,
  needs:
  - an entry in `docs/checks.md` with its band;
  - its variant registered in its `@check(...)`;
  - plain words for the web pages in `checker/web/finding_words.py`
    (`tests/test_web_finding_words.py` fails without them);
  - golden reports updated via `scripts/update_golden.py`.
- A collector change is described in `docs/collector-modules.md`.
- Score and band changes must be explained in `docs/scoring.md` (under
  "Tuning" for calibration changes).
- When what's stored changes meaning, bump its version, with a line in the
  comment above it saying what changed: `CHECKS_VERSION`
  (`checker/checks/__init__.py`), `SNAPSHOT_VERSION` (`checker/snapshot.py`),
  `PARSER_VERSION` (`checker/events.py`), `SCORING_VERSION`
  (`checker/scoring.py`), `OFFICIAL_VERSION` (`checker/official.py`),
  `MASKING_VERSION` (the collector). Stored analyses are then redone.
- Weaknesses stay private until fixed. A way to hide from the checker, or a
  hole in it, never goes in a public issue, pull request or commit message
  before the fix ships; reports go through security advisories
  (`SECURITY.md`).
- `extra="forbid"`-style strictness applies to report/schema changes: prefer
  failing loudly over silently accepting new shapes.
- The tool is not on PyPI by design. Releases are the maintainer's: signed
  by hand with an offline key and checked against hashes
  (`docs/releasing.md`). An agent can prepare the release pull request into
  `dev`: `__version__` and `COLLECTOR_VERSION` set to the same `X.Y.Z`, the
  dependency lock refreshed (`python scripts/release.py lock`, then
  `pip-audit`), and the CHANGELOG's Unreleased section given the version and
  date. Add to that section as changes land.
- Proofs on throwaway Linode servers (`tests/integration/*_proof.py`,
  `calibrate.py`) cost money: run one only with the maintainer's approval,
  usually by the maintainer.
- Changes to the README, docs and issue templates go through a pull request
  like any other; code changes to checks, scoring or the collector also need
  a clear reason and tests.

## Testing golden reports

`tests/golden/` pins findings and scores of real analyses of throwaway
servers. After a deliberate check or scoring change:
`python scripts/update_golden.py` rewrites them and shows what moved. New
cases come from a proof run's `--golden` export, with addresses replaced;
check that none survived before committing. Never commit data from a real
server.

## Diagnostics and plans

- Architecture and decisions: `DESIGN.md` and `plans/` (dated build plans).
- Threat packs live in `compromise-checker-packs`, and only for an attack
  that is being exploited and leaves signs on a server the checker can see
  (`docs/packs.md`, "Which threats get a pack").
- `docs/agents/` holds issue-tracker and triage-label mappings; see
  `/setup-matt-pocock-skills` and `/triage` skills if installed.
- Issues are public: never paste a report, bundle, log lines, host name or
  account name into one. Check id + system + version are enough.

## Validation

Before committing a code change, run the full bar from the repository root:
`ruff check . && ruff format --check . && pytest -n auto`. Update golden
reports only when the change means to move them; confirm CI's lint selects
(E, F, W, I, UP, B, S) still pass. `tests/test_repo_text.py` refuses invisible
and direction-changing characters: write such a character with `chr()`,
never pasted or as an escape that a tool might turn into the real one.
