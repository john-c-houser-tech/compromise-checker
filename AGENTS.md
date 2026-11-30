# AGENTS.md — Compromise Checker

OpenCode and agent instructions for this repository. Mirrors the conventions
kept in Claude's `CLAUDE.md` files elsewhere; read before making changes.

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
- Marketing/visibility changes to README, docs, and issue templates are fine
  without asking; code changes to checks, scoring, or the collector need a
  clear reason and tests.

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