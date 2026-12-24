# Fuzzing the parsers, and the OpenSSF Scorecard (2026-12-05)

Draft 2. Step 2 of the list drawn up after the outside evaluation of 0.1.6 (2026-11-26): "the
proofs are manual … and there is no third-party audit or fuzzing evidence. … it is still
self-verification." Step 1, the deploy-day work, is done (`plans/deploy-day-plan-2026-11-26.md`).
John chose this step on 2026-12-05. All five decisions were settled by John on 2026-12-05, below.

## The problem

Everything the checker concludes rests on code that reads bytes it can't trust. The worst case
is the collector's stream. On a server that has been broken into, root controls every byte the
controller receives: the gzip, the JSON Lines, and every log line, file and listing inside them.
If a crafted stream crashes the parser, makes it hang, or makes it read a value wrongly, the
intruder has blinded the checker on exactly the server where it matters. Today the parsers are
tested with inputs we wrote ourselves, and nothing searches for the inputs we didn't think of.

A fuzzer does that search. It feeds a parser millions of generated inputs, keeps those that reach
new code, and reports any input that crashes the parser or runs over a time limit.

Fuzzing also answers part of the evaluation's "self-verification" point in a form an outsider can
check: the harnesses and their corpus are public, anyone can run them, and the OpenSSF Scorecard
counts them. The Scorecard is a public, automated rating of a repository's security practices
(pinned dependencies, code review, signed releases, fuzzing and more). Security reviewers at
institutions read it before they read anything else.

## What reads untrusted bytes

In order of exposure:

| Input | Who controls it | Entry points |
|---|---|---|
| The collector's stream | root on the server (a log line: any local user) | `protocol.read_stream`, `StreamReader.feed` / `finish` |
| Records into events and the snapshot | the same | `EventBuilder` and `SnapshotBuilder` fed by `Tee`, as `analysis.parse_bundle` does; `events.classify`, `classify_mail`, `classify_exim`; `snapshot.firewall_lines`, `firewall_json_lines`, `f2b_chain_rules_json`, `f2b_chain_rules_iptables`, `pam_lines`, `sshd_lines`, `sudoers_lines`, `php_settings`, `resolver_directives` |
| The checks over that snapshot and those events | the same | `checks.run_checks` over a `Context` built from a parsed snapshot and events |
| Packs, the pack index, the key list | anyone who can serve the pack URL, until the signature is checked; the signature parsing itself always | `packs.format.read`, `packs.pull.read_index`, `packs.trust.read_key_list` |
| Release manifests | anyone on the network path, until the signature is checked | `releases.read_manifest` |
| Distribution package data | a mirror, until gpgv and the hashes are checked | `verify.deb`: `release_hashes`, `decompress`, `packages_index`, `ar_members`, `deb_files`; `verify.rpm`: `split_package`, `header_files`, `payload_files`; `verify.gpg.dearmor` |
| The advisor's answers | the model, which read the server's log text | `schema.model_validate_json` in `advisor/client.py`, then `advisor.proposals.judge` |
| Whitelist layers | the operator | `whitelist.read_layer` |

## What counts as a failure

Each harness lists the exceptions its parser is allowed to raise on bad input: `ProtocolError`
and `IncompleteStream` for the stream, `PackError` for packs, and so on. Anything else counts as
a failure, as does an input that runs past the per-input time limit (5 seconds, the same for
every harness), or past a memory limit (2 GiB). The time limit is what catches a regular
expression that a crafted log line can make run for minutes.

Where it's cheap, a harness also checks a property: the stream read in random pieces gives the
same records as the stream read whole, and the same records always give the same snapshot.

## How the harnesses are built

- One file per input under `fuzz/`, each with a `test_one_input(data: bytes)` function. The same
  function serves the fuzzer and the ordinary test suite.
- A committed corpus per harness under `fuzz/corpus/<harness>/`. The seeds come from real
  shapes: streams from the collector's own tests, the golden cases' records, the packs that are
  live, Ubuntu and Rocky package data already used in `tests/test_verify.py`. Every failure the
  fuzzer finds becomes a corpus file when its fix ships.
- `tests/test_fuzz_corpus.py` runs every corpus file through its harness on every CI run, on
  Python 3.12 and 3.15. It needs no fuzzer, so a fixed failure can't come back unnoticed.
- The stream harnesses can't get far on random bytes, since nearly every input fails the gzip
  check first. They use a mutator that unpacks a seed stream, changes its records (fields,
  lengths, order, nesting, odd characters, invalid UTF-8) and packs it again, so most inputs
  reach the builders and the checks.
- `scripts/fuzz.py <harness> --minutes N` runs one harness or all of them. The fuzzer is atheris
  (decision 1). It publishes wheels for Python 3.12 to 3.14 and none for 3.15, so it goes in its
  own `fuzz` extra in `pyproject.toml`, installed into a separate virtual environment
  (`.venv-fuzz/`, ignored by git).

## Failures found are weaknesses

A crafted stream that crashes or stalls the parser is a way to hide from the checker. Under
AGENTS.md's hard rule, it stays private until fixed: each one goes into a security advisory and
is fixed in its private fork, the way the fail2ban fixes were. A failure in an input only the
operator writes (a whitelist layer) is an ordinary bug and gets an ordinary pull request.

That's why decision 2 asks where the fuzzer runs. Logs from GitHub Actions on a public repository
are public, and atheris prints the input that failed.

## Decisions

1. **Which fuzzer.** Settled: atheris (John, 2026-12-05). Recommended: atheris, Google's coverage-guided fuzzer for Python (libFuzzer
   underneath). It keeps the inputs that reach new code, which matters for the binary formats
   (rpm headers, `.deb` archives, gzip) and for the nested records, and the Scorecard recognises
   it. The cost is a second environment, since it has no Python 3.15 wheel. The alternative is
   Hypothesis, which runs inside pytest on any Python version. It generates inputs from strategies
   we would write, but it doesn't follow coverage, so it finds less in the binary parsers.
2. **Where the fuzzer runs.** Settled: on the laptop only, failures saved outside the repository
   (`~/fuzz-findings/`); public CI replays the committed corpus (John, 2026-12-05). Recommended: on this laptop (by me, during sessions, or by John
   with `scripts/fuzz.py`), with any failures written to a folder outside the repository. Public
   CI only replays the committed corpus. The alternative is a scheduled job in a private copy of
   the repository, which would cost Actions minutes from the account's monthly allowance.
3. **Publish the Scorecard.** Settled: yes, published to scorecard.dev with a README badge (John,
   2026-12-05). Recommended: yes. A workflow runs the Scorecard on each push to
   `main` and once a week, and publishes the results to scorecard.dev, with a badge in the README.
   The score is public, low checks included. "Code-Review" will stay low because the one maintainer
   merges every pull request without a second person's approval, and that's honest.
4. **What to change for the Scorecard.** Settled: all three, Actions pinned to commit hashes,
   Dependabot for the Actions only, CodeQL's default setup (John, 2026-12-05). Recommended: pin every GitHub Action to a commit hash
   rather than a tag, add Dependabot for the Actions only (the Python lock is already refreshed
   and audited at each release, so Dependabot pip pull requests would be noise), and turn on
   CodeQL's default setup. Each is small, and each closes a real gap. A moved tag on a
   third-party Action, for one, could run someone else's code in CI. The repository's ruleset
   on `main` stays as it is.
5. **The OpenSSF Best Practices badge.** Settled: yes, after the Scorecard; I draft the answers,
   John enters them, and any criterion not yet met comes back to him as a question (John,
   2026-12-05). Recommended: yes, after the Scorecard. It's a
   questionnaire at bestpractices.dev that John fills in, signed in with GitHub. I draft every
   answer, with links to where the repository shows it.

## Steps

One pull request each, into `dev`, each with two independent reviews before John merges it.

- **F.1** The frame: `fuzz/`, `scripts/fuzz.py`, the `fuzz` extra, `tests/test_fuzz_corpus.py`,
  and the first harness, the collector's stream (`protocol`), with its mutator and seeds.
- **F.2** Records into events and the snapshot, the line parsers listed above, and the checks
  over the result.
- **F.3** Packs, the pack index, the key list and release manifests.
- **F.4** Distribution package data (`verify.deb`, `verify.rpm`, `verify.gpg`).
- **F.5** The advisor's answers and whitelist layers.
- **S.1** The Scorecard workflow and the README badge (decision 3).
- **S.2** The changes from decision 4.
- **S.3** The Best Practices answers, for John to enter (decision 5).

Each F step ends with a fuzzing run of its harnesses. Failures go to advisories (above). The
pull request says how long the harnesses ran and how much code they reached, never what failed.
A new `docs/fuzzing.md` arrives with F.1 (how to run the harnesses, what each covers) and grows
with each step.

## The Scorecard, as built

- **S.1** (2026-12-10). `.github/workflows/scorecard.yml`, from the Scorecard action's own
  example: it runs on each push to `main`, once a week, and when a branch rule changes, and
  publishes to scorecard.dev and to the repository's code scanning page. Its four Actions are
  pinned to commit hashes from the start. The Scorecard only reads the default branch, so the
  first result, and the README's badge, appear once this reaches `main`.

- **S.2** (2026-12-10). Every Action in `ci.yml` is pinned to the commit hash of its current
  release, with the version in a comment (`release-notes-label.yml` uses none).
  `.github/dependabot.yml` watches the Actions only, weekly, one grouped pull request into
  `dev`. Since 2026-12-23 it proposes a release only once it's 7 days old (John). CodeQL's
  default setup is a repository setting, not a file: turned on for Python and the workflows on
  2026-12-10.

- **S.4** (2026-12-17). CodeQL moved from default setup to `.github/workflows/codeql.yml` (John,
  2026-12-17). Default setup scans only pull requests into `main`, so the work arriving through
  `dev` went unscanned until the next merge to `main`: Scorecard's SAST check found 3 of the last
  30 commits scanned. The workflow runs on pull requests into `dev` and `main`, on pushes to
  both (so a pull request has its base's results to compare with) and weekly, with the same languages, query suite and categories. Default setup is
  turned off as it merges, since GitHub refuses a workflow's results while it is on.

- **S.3** (2026-12-10). The draft answers for all 67 passing-level criteria are in
  `plans/best-practices-answers-2026-12-10.md`, with seven questions for John at the top. One
  blocks the badge: a written rule in CONTRIBUTING.md that new work comes with tests.

## As built

- **F.1** (2026-12-05). Each harness's function is `one_input(data)`, not `test_one_input`, so
  pytest doesn't collect it as a test. The stream harness feeds each input whole and in pieces
  and fails if the two disagree; it also fails when the reader records "the stream couldn't be
  read", since the reader turns any unexpected error into a broken stream. The first run found
  that deep nesting crashed the reader. That became advisory GHSA-fx89-rw83-qx2q, widened by its
  reviews to the stream's size and shape, fixed in its private fork and released in 0.1.10.
  Its inputs are in the corpus as `fixed-*`, added after the advisory was published. Fuzzing
  after the fix: about 14.8 million inputs over three runs, the stream path's coverage level at
  about 200 edges, no failures. The seeds are made up in `seeds()`, not taken from the
  collector's tests or the golden cases as planned: those hold real-looking hosts' data, and
  made-up seeds cover every record type all the same.

  In 0.1.11 (GHSA-rxrq-m72j-wm7v) each host's stream moved to a reader process of its own
  (`checker.bundle_reader`); the harness reads through the same `_Observer`, and the corpus
  test runs every stream input through the reader process too. The reviews of F.1 added: the
  `fixed-*` inputs must stay refused for their reason (four of five passed on 0.1.9 as
  `partial`), a time limit per corpus input, a reproducer of GHSA-rxrq (`fixed-long-number`),
  values in the mutator aimed at the 20-digit rule and the scan for strings, the summary
  written as strict JSON for broken streams too, and the records compared between whole and
  pieces, not only the status and summary. Fuzzing after those changes, on 0.1.11's reader:
  2.07 million inputs in 10 minutes, 205 edges, no failures.
- **F.2** (2026-12-05). Two harnesses: `fuzz/analysis.py` (a collection's records through the
  event and snapshot builders, the tool's own session marked, every check with a made-up threat
  pack in force, the score, the coverage and the official checks' targets; then again with the
  crafted collection as the one before an honest one) and `fuzz/lines.py` (each line parser fed
  lines directly, and whole log lines through the event builder's sources). The checks are
  fuzzed through the analysis harness, not one of their own. Its seeds are made up, like F.1's. Within its first
  minute it found that record fields of another type than the collector sends could stop an
  analysis or make checks fail. That became advisory GHSA-96cr-658g-hm2c, fixed in its private
  fork and released in 0.1.12. The fix's reviews widened it from the fields found to a table of
  every field the analysis reads (`checker/record_shapes.py`): a record or file that doesn't fit
  is set aside, marked incomplete and listed in the coverage, and the analysis guards what it
  still can't read. With `record_shapes.STRICT` set, the harness treats a guard catching
  anything as a failure. The four inputs that failed on 0.1.11 are in the corpus as `fixed-*`,
  added after the advisory was published, and a test checks each is set aside or refused for
  its reason. The reviews of F.2 widened what the analysis harness runs to all of the above
  (at first it skipped the own-session marking, the packs, the coverage and the second pass),
  split the line seeds by program so each reaches its rules, and added the event builder's
  sources to the line harness. Fuzzing numbers are in the pull request.
  After 0.1.14 shipped, the line harness's corpus gained eight `fixed-*` inputs built from what
  advisories GHSA-6crw-9x4p-h2r5, GHSA-385g-frwq-wq4j and GHSA-jg55-443r-wj9p found, not from
  fuzzing: on the release before each fix, five take 15 seconds to forever and three raise; each
  now takes milliseconds.
  A re-review then found four gaps, all closed: the threat pack had no application, so the
  judging of version folders in web roots wasn't fuzzed (it has one now, and the seed a version
  folder); Postfix, Exim and journald settings and the shell-history scan weren't in the line
  harness (they are now); a corpus input that never ends would have hung CI rather than failed
  (an alarm now stops each after 5 seconds); and the line harness's log sources took a syslog
  line's year from today's date (they now have a manifest and file times, as a collection does).
- **F.3** (2026-12-10). One harness, `fuzz/packs.py`, for packs, the index, the key list,
  release manifests, and the minisign signatures and public keys. The plan's table had these
  files as untrusted "until the signature is checked". As built, the tool checks the signature
  before it reads any of the four, so of them only the signature's parsing reads an outsider's
  bytes. That parsing is fuzzed as it stands, with a property: a signature is accepted only if
  a made-up key really made it, over that file, with that comment, and that key is trusted.
  The files are fuzzed past the signature too, because a mistake in a signed file reaches
  every site that pulls it: packs and the index go straight to their readers, and the key list
  and manifest, whose readers check the signature themselves, are signed by the harness with a
  made-up key trusted for one call. A pack that reads is put in force with every check run
  (through the analysis harness's `_evaluate`), so the version comparisons, globs, and event
  and snapshot rules a pack carries are fuzzed with it. The mutator changes values and shape
  in the YAML or JSON and writes it out again, and changes what a signature's base64 holds.
  It found one failure, on the first input aimed at it: a release manifest nested some 30,000
  levels deep raised `RecursionError` out of `releases.read_manifest` on Python 3.12 and 3.13.
  Only a manifest signed by the release key is read, so this was an ordinary bug, not a
  weakness: it is fixed in the same pull request, with its input in the corpus as
  `fixed-manifest-deep-nesting`.

  The reviews of F.3 added: two more made-up collections for a pack to be in force over (the
  host fixed part-way through the window, and a Rocky Linux host, so the rpm version
  comparison and the fix-time paths run), web logs and program starts marked as collected on
  the first (rules over them were only ever gaps), a second pack in force beside the fuzzed
  one on some inputs, names the tool knows and real times in the mutator (a changed check or
  section name used to skip the evaluation, and a time could only be copied), a manifest's
  version and wheel name changed together, signatures recorded by key and not by key id (two
  of the made-up keys share one), and a mutator that can't raise. A test checks what each
  seed pack finds on each collection; the seeds' `worker-child` detection names a built-in
  check that finds nothing there. Not fuzzed: the downloads, the list of releases an update
  check reads, the installer's own copy of the signature check, the store that keeps packs in
  force and its state file, an organization's own keys in the configuration, how a host's
  packs are chosen. Fuzzing numbers are in the pull request.

- **F.4** (2026-12-10). One harness, `fuzz/verify.py`, for the package data the off-server
  checks download. The rpm lookups (`Rpm.files`, `Rpm.contents`) run whole against a made-up
  site that serves the input, the first download in part, with gpgv's one answer stood in for;
  the Ubuntu readers are called one by one (`deb_files`, `decompress` then `packages_index`,
  `release_hashes`, `Ubuntu._copies` on Launchpad's answer), as are gpgv's status lines and
  the armored keys. Beyond the plan's list it reads the rpm payload (cpio), the vault's
  listing and Launchpad's answer, which are the parts an outsider writes before anything
  vouches for them, along with an rpm's first bytes. The mutator takes each format apart,
  changes a part and sets the checksums and hashes right again. The seeds are built by hand,
  the compressed parts as stored blocks, so they don't depend on a library's version. It
  found five inputs that raised `ValueError` or `TypeError` where a refusal was meant: a
  vault listing with a minor release of 5,000 digits; a signed list with a size in digits
  `int()` doesn't take, or of 5,000 digits; a Launchpad answer whose pocket is a list; and a
  `.deb` whose tar holds a sparse file's map that isn't numbers (Python's `tarfile` lets its
  own `ValueError` through). `Verifier.package` reports any of these as "couldn't check it",
  as it does a failed download, so none gave an outsider anything a refused connection
  doesn't: ordinary bugs, fixed in the same pull request, each with its input in the corpus
  as `fixed-*`. A sixth came later in the run: a `.deb` whose tar holds a sparse file that says
  it is far larger than the archive (a million million bytes in a 1.5 KB input) had `tarfile`
  build that many zeros in memory. A `.deb` is read only after its SHA-256 matched the
  distribution's signed package list, so it takes the distribution's key: also an ordinary
  bug, fixed here (a member larger than its archive refuses the package). A seventh, found by
  running the fuzzer under a hard memory limit: the xz reader took the old `.lzma` format
  too, and either format's header can ask for a dictionary of up to 4 GiB; it now reads xz
  only, with 256 MiB for the decoder (xz -9 needs 65). Everything unpacked has matched a
  signed hash first, so this too is an ordinary bug. Three more stops
  were the harness's own: its mutator wrote as many values as a tag's count said; it asked
  the fuzzer's byte mutator for a buffer as large as a cpio entry said its contents were
  (1.7 GiB, once in half a million inputs, which took longest to find); and a few kilobytes
  of zstd unpack to the readers' whole limit (512 MiB for a `.deb`'s data, about twice that
  in memory), which the tool allows and the fuzzer's 2 GiB doesn't, so the harness lowers
  those two limits to 4 MiB for each call. The review of this step found three more in the `.deb` reader, all behind
  the same signed hash: many sparse files that are each smaller than the archive and together
  far larger (hours of hashing zeros; the limit is now on their sum); archive-wide pax headers,
  whose records `tarfile` copies into every member (1.6 GiB from 13 KB; more than 64 records
  now refuse the package, and dpkg-deb writes none); and a run of long-name headers that
  ended in `RecursionError`. It also found the mutator looping without end on a tar size
  written with a minus sign. The second review found that a sparse file of a negative
  size made room in that sum for the rest (refused now), and `tarfile`'s own `IndexError` for
  an old sparse header cut short. It also measured what is left: `tarfile` parses a member's
  headers before any check here runs, so one large pax header or sparse map costs up to 25
  times the archive in memory (415 MiB from 16 MiB), and the archive may be 512 MiB. Closing
  that means refusing sparse members and archive-wide headers outright and capping a header's
  size, or a lower limit: a decision for John, asked in the pull request. John chose the
  first (2026-12-10), done as its own pull request after this one: `deb._Member` refuses a
  sparse file, an archive-wide header, a long name over 4,096 bytes, and more than 1 MiB of
  extended headers in the whole archive, at the point `tarfile` is about to read each. (The
  first cut allowed 1 MiB for each header; its review measured 15 to 34 times the archive in
  memory from many headers under that limit, so the limit is on their sum, and a name is
  held to a path's length.) That hangs on methods of `tarfile`'s that aren't its
  public interface (`_proc_member`, `_proc_sparse`, `_proc_gnusparse_*`, `_apply_pax_info`), chosen over a scan
  of our own because a second reading of the headers can disagree with `tarfile`'s about
  where they are, and a crafted archive could hide a header in the difference. So that a
  Python which renames them can't drop the refusals without a sign, the reader first tries
  ten small archives of its own, one or more for each method, and reads no `.deb` at all
  unless each is refused by the method meant to refuse it (reported as the checker's
  machine's trouble, asked again, never kept against the package). Checked
  against 244 packages from Ubuntu 24.04 (226 zstd, 15 xz, 3 plain; 56,522 tar entries, all
  of them directories, files, symlinks and GNU long names): every one read, with the same
  result as the reader before the change. Not fuzzed: gpgv itself, the downloads, a
  whole Ubuntu lookup, the verifier's cache, and the names and versions a lookup is asked for
  (the harness asks for one fixed package). Fuzzing numbers are in the pull request.

- **F.5** (2026-12-10). One harness, `fuzz/advisor.py`: the advisor's answers for its four
  roles, the case's text read for words that address an AI, whitelist layer files, and path
  patterns. An answer goes through the role's schema and check and then through what the tool
  does with it: proposals are judged against the findings of a made-up host (the analysis
  harness's seed collection, every check run) and written to the proposal file; coverage
  suggestions are judged against the catalogue; remediation steps are read for what destroys
  evidence. Each accepted rule is held to what `docs/advisor.md` promises, by checks written
  apart from the judge's: it hides exactly the findings it names, none critical, nothing more
  in the host's other assessments or its group's (which hold near neighbours of each finding),
  ends within 90 days, has its own id, and is for no check whose rules are by hand; nothing is
  accepted for a host assessed High or Critical, with a chain, or with text that addresses an
  AI. A layer is read from disk, merged with its profiles and applied to the same findings. A
  pattern is matched by the tool and by the same rule as a regular expression. The harness
  found four kinds of failure, and its review two more, all in files the operator or the tool
  itself writes, so ordinary bugs, fixed in the same pull request with their inputs in the
  corpus: a layer with a list as a mapping key raised `TypeError`; a layer with a value that
  doesn't fit its YAML tag (`!!bool maybe`, `!!timestamp x`) raised PyYAML's own `KeyError`
  or `AttributeError`; a layer with hundreds of errors took minutes to refuse, since each
  error's line was found by reading the whole file again; `steering()` raised `TypeError` on
  a case whose chains aren't a list (the tool builds the case itself, and a failed check
  already keeps the answer with a warning); a layer nested 900 deep raised `RecursionError`;
  and a layer whose alias repeats hundreds of mistakes built a message of megabytes (the
  first fifty are now listed and the rest counted). The first review also broke the judge
  eighteen ways and the harness of the time noticed four, which is why the checks of an
  accepted rule are now its own, with a test that breaks the judge and expects to be told.
  The second review found the mutator had never changed a tree that held a number (every
  proposal and every layer: it fell back to byte changes), two false alarms (a path ending in
  a slash under `**`, a deeply nested case), a pattern check that could stall, and PyYAML's
  `IndexError` for `!!int ''`. All fixed. It then broke the tool 35 ways, and the harness
  noticed 11. What it still misses: `build` ignoring `disable` or a repeated id; an
  explanation's verdict or a remediation's urgency against the band; `steering()` skipping a
  finding's text; the proposal file's read-back; and whatever the made-up host gives the
  judge nothing to work on (no finding with an address, none suppressed, no two in one
  directory, critical ones only from hand-only checks, one group neighbour that the host's
  own neighbour always shadows). A fuller made-up host is the next step for this harness.
  Not fuzzed: the request and the reply's envelope, pseudonyms, storing and showing an
  answer, the web forms that approve a proposal, group and site layers merged under a
  host's; maintenance windows, expected accounts and `correlated_with` rules are read but
  have nothing to hide on the made-up host. Fuzzing numbers are in the pull request.
