# Contributing to Compromise Checker

Thank you for considering a contribution. The project is new, run by one
person, and needs hands more than anything, so even small help counts.

## Reporting, before coding

Issues are public. **Never paste a report, a bundle, a host name, an
address or account name into one.** The check's id, the system name and the
tool's version are enough.

- **Something broke?** Open a blank issue with the version, the system and
  the steps to reproduce.
- **A finding about something normal?** Use the **False alarm** issue
  template. These are the most useful reports.
- **You ran it?** The **I ran it** issue template. A "worked fine" counts.
- **An idea or a question?** [Discussions](https://github.com/john-c-houser-tech/compromise-checker/discussions).
- **Missed detection or vulnerability?** Privately, via
  [Security advisories](https://github.com/john-c-houser-tech/compromise-checker/security/advisories/new).
  See [SECURITY.md](SECURITY.md).

Before a substantial change, open an issue or a discussion describing it, so
effort isn't wasted on something already in progress. The [plans/](plans/)
folder and [ROADMAP.md](ROADMAP.md) say what is happening next.

## Building and testing

```
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && pytest -n auto
```

- A change in what the tool does comes with tests for it, in the same pull
  request.
- `-n auto` mirrors CI and runs every test. `pytest` (no flag) runs one at a
  time and is fine for a quick check.
- The collector (`checker/collector/collector.py`) must stay Python 3.9
  compatible and standard-library only, since it runs on the targets' Python.
  CI runs its tests with each supported distribution's system Python.
- Lint and format are enforced in CI. Please run them before pushing.
- CI installs from `release/ci-requirements.lock`, with every file checked by
  its hash. A change to the dependencies in `pyproject.toml` needs the lists
  written again: `python scripts/release.py lock --package NAME`, with the
  [uv](https://docs.astral.sh/uv/) version that `release/ci.in` pins, and CI
  fails until they match.

## Code rules that keep the project honest

These are load-bearing; changes here are discussed in issues, not just in
PRs:

- The collector **writes nothing** on the target. The proof is in
  `tests/integration/readonly_proof.py`; if a change can write, it needs an
  explicit allowance with a stated reason, like the one in
  [docs/security-and-privacy-policy.md](docs/security-and-privacy-policy.md).
- Findings are evidence-backed. A new check needs the checks documentation,
  golden-report updates via `scripts/update_golden.py`, and a stated band.
- Scores and bands are decided in [docs/scoring.md](docs/scoring.md); keep a
  change to checks or scoring explained there.

## Threat packs

Packs are authored in the separate [`compromise-checker-packs`](https://github.com/john-c-houser-tech/compromise-checker-packs)
repository (CC BY 4.0). Each pack needs a concrete attack that leaves signs
on a server, the source or IOCs behind it, and tests against scratch servers.
See [docs/packs.md](docs/packs.md) for what qualifies. If you have an attack
in mind, open a discussion with "Pack idea:" in the title.

## Reviews and merges

Branch from `dev` and open the pull request against `dev`; the maintainer
merges `dev` into `main` for a release. Reviews happen on the pull request,
CI must be green (`CI result`), and merges are merge commits.

## Recognition

Contributors are thanked in the release notes. There is no expectation to
sponsor, but the project can be funded by threat-pack and distribution
sponsorship (see [docs/sponsoring.md](docs/sponsoring.md)); a pack idea you
bring may attract one.
