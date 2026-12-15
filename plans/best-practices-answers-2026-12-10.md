# OpenSSF Best Practices badge: draft answers (S.3)

Date: 2026-12-10. Step S.3 of `plans/fuzzing-scorecard-plan-2026-12-05.md`, decision 5 (John,
2026-12-05): I draft every answer, John enters them at bestpractices.dev, and anything not yet
met comes back to him as a question.

This is the passing level: 67 criteria. To pass, every MUST has to be Met (or N/A where the
form allows it), and every SHOULD Met or answered with a reason.

Entered 2026-12-14 as project 18187 (https://www.bestpractices.dev/projects/18187): passing,
100%. The badge is in the README.

## How to enter them

1. Go to https://www.bestpractices.dev and sign in with GitHub.
2. Choose "Get your badge now" and give the repository's address:
   `https://github.com/john-c-houser-tech/compromise-checker`. The form fills in what it can
   read from GitHub.
3. Work down the tables below. The first column is the criterion's name as the form shows it
   in small type, the second the answer to pick, the third the text or address to paste.
4. Save. The page then gives the badge's Markdown for the README. Send it to me and I'll add
   it next to the Scorecard badge.

Addresses below point at `main`. Some of what they cite (the fuzzing docs for F.3 to F.5, the
Scorecard workflow) is on `dev` until the next release, so enter the answers after that.

## John's answers (2026-12-11)

All seven questions are settled; the table rows below carry the answers.

1. The written test rule is in CONTRIBUTING.md (#339).
2. Bug reports and ideas: Met, none from outside yet.
3. Vulnerability reports: N/A, none from outside yet; the advisories came from the project's
   own reviews, and the answer names the AI models used for them.
4. Coverage: 91% of statements, measured with coverage.py over the full suite on 2026-12-10.
5. Secure design and common errors: Met, with John's justification listing the layers of testing.
6. Secret scanning and push protection are both on (push protection since 2026-12-11).
7. CodeQL: all 32 first findings looked at on 2026-12-11; 30 dismissed with reasons (none was a
   real weakness), the other 2 fixed by requiring TLS 1.2 or newer (#340).

## The answers

### Basics

| Criterion | Answer | What to enter |
|---|---|---|
| `description_good` | Met | The README's first lines say what it does: checks Linux servers for signs of a break-in. |
| `interact` | Met | README and CONTRIBUTING.md say how to get it, report bugs and contribute. |
| `contribution` | Met | https://github.com/john-c-houser-tech/compromise-checker/blob/main/CONTRIBUTING.md |
| `contribution_requirements` | Met | https://github.com/john-c-houser-tech/compromise-checker/blob/main/CONTRIBUTING.md ("Building and testing", "Code rules that keep the project honest": lint, format, tests, the collector's rules). |
| `floss_license` | Met | AGPL-3.0-only. |
| `floss_license_osi` | Met | AGPL-3.0 is OSI-approved. |
| `license_location` | Met | https://github.com/john-c-houser-tech/compromise-checker/blob/main/LICENSE |
| `documentation_basics` | Met | https://github.com/john-c-houser-tech/compromise-checker/blob/main/docs/install.md and the README; the rest of https://github.com/john-c-houser-tech/compromise-checker/tree/main/docs. |
| `documentation_interface` | Met | https://github.com/john-c-houser-tech/compromise-checker/blob/main/docs/commands.md (every command), https://github.com/john-c-houser-tech/compromise-checker/blob/main/docs/report-json.md (the report's JSON), https://github.com/john-c-houser-tech/compromise-checker/blob/main/docs/collector-protocol.md. |
| `sites_https` | Met | GitHub and https://nouriloop.com are HTTPS only. |
| `discussion` | Met | GitHub Issues and Discussions: https://github.com/john-c-houser-tech/compromise-checker/discussions |
| `english` | Met | Documentation and issues are in English. |
| `maintained` | Met | Releases every few days; see the commit history. |

### Change control

| Criterion | Answer | What to enter |
|---|---|---|
| `repo_public` | Met | https://github.com/john-c-houser-tech/compromise-checker |
| `repo_track` | Met | Git. |
| `repo_interim` | Met | Work is merged into the public `dev` branch between releases. |
| `repo_distributed` | Met | Git. |
| `version_unique` | Met | Each release has its own version (0.1.15 is the latest). |
| `version_semver` | Met | MAJOR.MINOR.PATCH. |
| `version_tags` | Met | Each release is tagged, e.g. v0.1.15: https://github.com/john-c-houser-tech/compromise-checker/tags |
| `release_notes` | Met | https://github.com/john-c-houser-tech/compromise-checker/releases and https://github.com/john-c-houser-tech/compromise-checker/blob/main/CHANGELOG.md |
| `release_notes_vulns` | Met | The changelog and release notes name each fixed vulnerability by its GitHub advisory id (for example GHSA-385g-frwq-wq4j in 0.1.14). |

### Reporting

| Criterion | Answer | What to enter |
|---|---|---|
| `report_process` | Met | https://github.com/john-c-houser-tech/compromise-checker/blob/main/CONTRIBUTING.md ("Reporting, before coding") |
| `report_tracker` | Met | GitHub Issues: https://github.com/john-c-houser-tech/compromise-checker/issues |
| `report_responses` | Met | No reports from outside the project yet; the maintainer's own issues are all answered. |
| `enhancement_responses` | Met | No reports from outside the project yet; the maintainer's own issues are all answered. |
| `report_archive` | Met | https://github.com/john-c-houser-tech/compromise-checker/issues |
| `vulnerability_report_process` | Met | https://github.com/john-c-houser-tech/compromise-checker/blob/main/SECURITY.md |
| `vulnerability_report_private` | Met | https://github.com/john-c-houser-tech/compromise-checker/blob/main/SECURITY.md (GitHub's private reporting, or security@nouriloop.com) |
| `vulnerability_report_response` | N/A | No vulnerability reports from outside the project yet. The published advisories all came from the project's own security reviews, done with several AI models: Claude Opus 5.5, Claude Fable 5.2, GitHub Copilot, Kimi K3.1 Pro and GLM 5.3. |

### Quality

| Criterion | Answer | What to enter |
|---|---|---|
| `build` | Met | `pip install -e ".[dev]"`; releases are built by `scripts/release.py` (docs/releasing.md). |
| `build_common_tools` | Met | pip and setuptools. |
| `build_floss_tools` | Met | Python, pip, setuptools: all FLOSS. |
| `test` | Met | pytest, about 5,950 tests, in https://github.com/john-c-houser-tech/compromise-checker/tree/main/tests. CONTRIBUTING.md says how to run them. |
| `test_invocation` | Met | `pytest -n auto`, the standard way for Python. |
| `test_most` | Met | 91% of statements, measured with coverage.py over the full test suite (2026-12-10). |
| `test_continuous_integration` | Met | GitHub Actions on every pull request and push: https://github.com/john-c-houser-tech/compromise-checker/blob/main/.github/workflows/ci.yml |
| `test_policy` | Met | https://github.com/john-c-houser-tech/compromise-checker/blob/main/CONTRIBUTING.md ("A change in what the tool does comes with tests for it, in the same pull request.") |
| `tests_are_added` | Met | Recent pull requests each carry tests for what they change (for example #323, #313). |
| `tests_documented_added` | Met | The same sentence in CONTRIBUTING.md. |
| `warnings` | Met | ruff (pycodestyle, pyflakes, bugbear, bandit's rules) on every CI run. |
| `warnings_fixed` | Met | CI fails on any ruff warning, so none are left. |
| `warnings_strict` | Met | Seven ruff rule sets, including the security set (S), and the formatter's check. |

### Security

| Criterion | Answer | What to enter |
|---|---|---|
| `know_secure_design` | Met | The maintainer designs for least privilege (a read-only collector, a scanner account without root by default) and treats everything a checked server sends as hostile. The project tests at several layers. Every code change runs about 5,950 unit and integration tests (several Python versions, the store on SQLite and on PostgreSQL), 31 golden reports that pin findings and scores, web interface tests, collector tests on Rocky 9 and 10 and Ubuntu 22.04, 24.04 and 26.04, a reproducible release build installed from its files alone, the fuzzing corpus and lint, and a Claude agent review with an attacker's view (GitHub Copilot on most). Alongside those: coverage-guided fuzzing runs, CodeQL, OpenSSF Scorecard, Dependabot, pip-audit at each release, and secret scanning with push protection; proofs on throwaway Linode servers (install, read-only access, PAM updates, proxy, detection of real attacks, a deploy-day false-alarm test) and a multi-day demo fleet run when a change calls for them; and wider reviews by other models (Claude Fable 5.2, Kimi K3.1 Pro, GLM 5.3). SECURITY.md and docs/security-and-privacy-policy.md describe the design. |
| `know_common_errors` | Met | The maintainer designs for least privilege (a read-only collector, a scanner account without root by default) and treats everything a checked server sends as hostile. The project tests at several layers. Every code change runs about 5,950 unit and integration tests (several Python versions, the store on SQLite and on PostgreSQL), 31 golden reports that pin findings and scores, web interface tests, collector tests on Rocky 9 and 10 and Ubuntu 22.04, 24.04 and 26.04, a reproducible release build installed from its files alone, the fuzzing corpus and lint, and a Claude agent review with an attacker's view (GitHub Copilot on most). Alongside those: coverage-guided fuzzing runs, CodeQL, OpenSSF Scorecard, Dependabot, pip-audit at each release, and secret scanning with push protection; proofs on throwaway Linode servers (install, read-only access, PAM updates, proxy, detection of real attacks, a deploy-day false-alarm test) and a multi-day demo fleet run when a change calls for them; and wider reviews by other models (Claude Fable 5.2, Kimi K3.1 Pro, GLM 5.3). SECURITY.md and docs/security-and-privacy-policy.md describe the design. |
| `crypto_published` | Met | Ed25519 (minisign signatures), age (X25519, ChaCha20-Poly1305) for stored evidence, SSH, TLS, PBKDF2-SHA256, SHA-256. All published and reviewed. |
| `crypto_call` | Met, with a note | The tool calls the `cryptography` library, pyrage, asyncssh, Python's ssl and Django. One exception to state: the installer verifies the release's signature with its own short Ed25519 check, because it runs before anything is installed and may use only Python's standard library. It verifies and never signs. |
| `crypto_floss` | Met | Every library above is FLOSS. |
| `crypto_keylength` | Met | Ed25519 and X25519 (about 128-bit security), SHA-256, ChaCha20 with 256-bit keys. |
| `crypto_working` | Met | The tool's own signatures, encryption and hashes use no MD5, SHA-1, RC4 or DES. (`dpkg --verify` on a checked server compares the MD5 sums dpkg keeps; the tool reports its result as one signal and trusts signed packages and SHA-256 where it verifies files itself.) |
| `crypto_weaknesses` | Met | As above. |
| `crypto_pfs` | Met | SSH and TLS 1.2+/1.3 key exchanges give forward secrecy. |
| `crypto_password_storage` | Met | The web interface stores passwords with Django's PBKDF2-SHA256, salted per user and iterated (checker/web/hashing.py). |
| `crypto_random` | Met | Python's `secrets` module and the libraries' own generators. |
| `delivery_mitm` | Met | Releases are fetched over HTTPS and checked against a minisign signature whose public key is in the installer; threat packs the same way. |
| `delivery_unsigned` | Met | File hashes come from the signed manifest, never from an unsigned page. |
| `vulnerabilities_fixed_60_days` | Met | Every published advisory was fixed before it was published: https://github.com/john-c-houser-tech/compromise-checker/security/advisories |
| `vulnerabilities_critical_fixed` | Met | As above; fixes have shipped within days. |
| `no_leaked_credentials` | Met | No credentials are in the repository. GitHub secret scanning is on, with push protection refusing a push that holds one. |

### Analysis

| Criterion | Answer | What to enter |
|---|---|---|
| `static_analysis` | Met | ruff with the bandit rule set on every CI run, and GitHub CodeQL (default setup, Python and Actions) since 2026-12-10. |
| `static_analysis_common_vulnerabilities` | Met | CodeQL and ruff's S rules look for common vulnerabilities. |
| `static_analysis_fixed` | Met | ruff findings fail CI. CodeQL's first 32 findings were each looked at (2026-12-11): 2 fixed (#340), 30 dismissed with a reason, none a real weakness. |
| `static_analysis_often` | Met | On every commit. |
| `dynamic_analysis` | Met | Coverage-guided fuzzing (atheris, libFuzzer underneath) of every parser of untrusted input: https://github.com/john-c-houser-tech/compromise-checker/blob/main/docs/fuzzing.md |
| `dynamic_analysis_unsafe` | N/A | Python, a memory-safe language. |
| `dynamic_analysis_enable_assertions` | Met | The fuzz harnesses check properties with assertions, and the test suite runs with assertions on. |
| `dynamic_analysis_fixed` | Met | Each failure the fuzzing found was fixed before release, with its input kept in the corpus that CI replays. |
