# AGENTS.md — Compromise Checker

Instructions for coding agents (OpenCode and others) working in this
repository. Read them before making changes.

## What this project is

An agentless, read-only compromise checker for RHEL 9+ and Ubuntu 22.04+
servers. Answers one question: has this server been broken into? Not a
vulnerability scanner or patching tool. AGPL-3.0, pre-release (0.1.x).

## Commands you can run

- Lint: `ruff check .` · Format check: `ruff format --check .`
- Tests: `pytest -n auto` (every core, as CI does). `pytest` for a single
  pass. Lint + format + tests all must pass before a change is considered
  done.
- Full bar: `ruff check . && ruff format --check . && pytest -n auto`

## Where work goes

- Branch from `dev`; open pull requests against `dev`. The maintainer alone
  merges `dev` into `main`, and releases from `main`. Never push to `main` or
  force-push.
- Stage files by name (`git add <path>`), never `git add -A` or `git add .`:
  the tree may hold untracked drafts that aren't part of the change.

## Hard rules (do not break)

- The **collector** (`checker/collector/collector.py`) must stay
  **Python 3.9 compatible and standard-library only**, because it runs on the
  target's own Python. Its tests run under each supported distribution's
  system Python in CI (`tests/collector/`). No third-party imports there.
- The collector **writes nothing** to the target server. The proof is
  `tests/integration/readonly_proof.py`. Any change that could write needs an
  explicit, stated permission in the security and privacy policy
  (`docs/security-and-privacy-policy.md`).
- Findings are evidence-backed. A new check needs an entry in
  `docs/checks.md`, a stated band, and updates to golden reports via
  `scripts/update_golden.py`.
- Score and band changes must be explained in `docs/scoring.md`.
- `extra="forbid"`-style strictness applies to report/schema changes: prefer
  failing loudly over silently accepting new shapes.
- The tool is not on PyPI by design. Releases are signed by hand and
  checked against hashes; see `docs/releasing.md`.
- Changes to the README, docs and issue templates go through a pull request
  like any other; code changes to checks, scoring or the collector also need
  a clear reason and tests.

## Testing golden reports

`tests/golden/` pins findings and scores of real analyses of throwaway
servers. After a deliberate check or scoring change:
`python scripts/update_golden.py` rewrites them and shows what moved.

## Diagnostics and plans

- Architecture and decisions: `DESIGN.md` and `plans/` (dated build plans).
- `docs/agents/` holds issue-tracker and triage-label mappings; see
  `/setup-matt-pocock-skills` and `/triage` skills if installed.
- Issues are public: never paste a report, bundle, log lines, host name or
  account name into one. Check id + system + version are enough.

## Validation

Before committing a code change: run the full bar; update golden reports only
when intended; confirm CI's lint selects (E, F, W, I, UP, B, S) still pass.
Commit scope should be one logical change.
