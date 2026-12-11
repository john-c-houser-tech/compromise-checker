# OpenSSF Best Practices badge: draft answers (S.3)

Date: 2026-12-10. Step S.3 of `plans/fuzzing-scorecard-plan-2026-12-05.md`, decision 5 (John,
2026-12-05): I draft every answer, John enters them at bestpractices.dev, and anything not yet
met comes back to him as a question.

This is the passing level: 67 criteria. To pass, every MUST has to be Met (or N/A where the
form allows it), and every SHOULD Met or answered with a reason.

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

## Questions for John first

Seven answers depend on you. The first is the only one that blocks the badge today.

1. **A written rule that new work comes with tests** (`test_policy`, a MUST, and
   `tests_documented_added`). We do this on every pull request, and AGENTS.md says it, but
   CONTRIBUTING.md doesn't state it for contributors. I recommend adding one sentence to
   CONTRIBUTING.md under "Building and testing": "A change in what the tool does comes with
   tests for it, in the same pull request." With that both answers are Met, citing
   CONTRIBUTING.md. Say yes and I'll open that small pull request.
2. **Replies to bug reports and ideas** (`report_responses`, a MUST, and
   `enhancement_responses`). The form asks whether most reports from the last 2 to 12 months
   were acknowledged. If you have answered what outside people filed, or nobody outside has
   filed yet, the answer is Met; with no outside reports, write "No reports from outside the
   project yet; the maintainer's own issues are all answered."
3. **Replies to vulnerability reports** (`vulnerability_report_response`). Met if every private
   report in the last 6 months was acknowledged within 14 days. If none has come from outside,
   pick N/A.
4. **Test coverage** (`test_most`, only SUGGESTED). It asks for 80% of statements. We have
   never measured it. I can measure it once (a few minutes, no change to the repository) so
   the answer is a number. Until then pick Unmet or leave it; it doesn't block the badge.
5. **Your own knowledge** (`know_secure_design`, `know_common_errors`, both MUST). These ask
   whether the primary developer knows secure design and the common kinds of vulnerability.
   Only you can attest to it. A justification that fits: "The maintainer designs for least
   privilege (a read-only collector, a scanner account without root by default), treats
   everything a checked server sends as hostile, and has each change reviewed twice with an
   attacker's view; SECURITY.md and docs/security-and-privacy-policy.md describe the design."
6. **Secret scanning** is off for the repository. It's free for public repositories, and it
   backs the `no_leaked_credentials` answer. I recommend turning it on with push protection
   (Settings, then Advanced Security). It isn't needed for the badge.
7. **CodeQL's first results.** The default setup went on today. `static_analysis_fixed` asks
   that medium and higher findings get fixed, so look at Security, then Code scanning, after
   the first run. I can't see those results from here unless you tell me to read them through
   the API.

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
| `report_responses` | **John** | Question 2 below. |
| `enhancement_responses` | **John** | Question 2 below. |
| `report_archive` | Met | https://github.com/john-c-houser-tech/compromise-checker/issues |
| `vulnerability_report_process` | Met | https://github.com/john-c-houser-tech/compromise-checker/blob/main/SECURITY.md |
| `vulnerability_report_private` | Met | https://github.com/john-c-houser-tech/compromise-checker/blob/main/SECURITY.md (GitHub's private reporting, or security@nouriloop.com) |
| `vulnerability_report_response` | **John** | Question 3 below. SECURITY.md commits to 3 business days. |

### Quality

| Criterion | Answer | What to enter |
|---|---|---|
| `build` | Met | `pip install -e ".[dev]"`; releases are built by `scripts/release.py` (docs/releasing.md). |
| `build_common_tools` | Met | pip and setuptools. |
| `build_floss_tools` | Met | Python, pip, setuptools: all FLOSS. |
| `test` | Met | pytest, about 5,900 tests, in https://github.com/john-c-houser-tech/compromise-checker/tree/main/tests. CONTRIBUTING.md says how to run them. |
| `test_invocation` | Met | `pytest -n auto`, the standard way for Python. |
| `test_most` | **?** | Question 4 below (coverage has never been measured). |
| `test_continuous_integration` | Met | GitHub Actions on every pull request and push: https://github.com/john-c-houser-tech/compromise-checker/blob/main/.github/workflows/ci.yml |
| `test_policy` | **Not yet** | Question 1 below. |
| `tests_are_added` | Met | Recent pull requests each carry tests for what they change (for example #323, #313). |
| `tests_documented_added` | **Not yet** | Question 1 below. |
| `warnings` | Met | ruff (pycodestyle, pyflakes, bugbear, bandit's rules) on every CI run. |
| `warnings_fixed` | Met | CI fails on any ruff warning, so none are left. |
| `warnings_strict` | Met | Seven ruff rule sets, including the security set (S), and the formatter's check. |

### Security

| Criterion | Answer | What to enter |
|---|---|---|
| `know_secure_design` | **John** | Question 5 below. |
| `know_common_errors` | **John** | Question 5 below. |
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
| `no_leaked_credentials` | Met | No credentials are in the repository. Question 6 below would have GitHub watch for it. |

### Analysis

| Criterion | Answer | What to enter |
|---|---|---|
| `static_analysis` | Met | ruff with the bandit rule set on every CI run, and GitHub CodeQL (default setup, Python and Actions) since 2026-12-10. |
| `static_analysis_common_vulnerabilities` | Met | CodeQL and ruff's S rules look for common vulnerabilities. |
| `static_analysis_fixed` | Met | ruff findings fail CI. CodeQL's first results need a look once its first run finishes (question 7). |
| `static_analysis_often` | Met | On every commit. |
| `dynamic_analysis` | Met | Coverage-guided fuzzing (atheris, libFuzzer underneath) of every parser of untrusted input: https://github.com/john-c-houser-tech/compromise-checker/blob/main/docs/fuzzing.md |
| `dynamic_analysis_unsafe` | N/A | Python, a memory-safe language. |
| `dynamic_analysis_enable_assertions` | Met | The fuzz harnesses check properties with assertions, and the test suite runs with assertions on. |
| `dynamic_analysis_fixed` | Met | Each failure the fuzzing found was fixed before release, with its input kept in the corpus that CI replays. |
