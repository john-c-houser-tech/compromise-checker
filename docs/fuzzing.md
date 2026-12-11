# Fuzzing

The checker's conclusions rest on code that reads bytes it can't trust. The
worst case is the collector's stream: on a server that has been broken into,
root controls every byte the controller receives. The fuzz harnesses search
for inputs that make that code fail, the ones nobody thought to write a test
for. The plan behind them is `plans/fuzzing-scorecard-plan-2026-12-05.md`.

The fuzzer is [atheris](https://github.com/google/atheris), Google's
coverage-guided fuzzer for Python (libFuzzer underneath). It feeds a harness
generated inputs, keeps those that reach new code, and stops at the first
input that fails.

## What counts as a failure

Each harness lists the exceptions its parser may raise on bad input (for the
stream, `ProtocolError`). Anything else is a failure, as is an input that
runs longer than 5 seconds or uses more than 2 GiB of memory. Some harnesses
also check a property, such as the stream giving the same result whether
it arrives whole or in pieces.

The analysis reads a record or file that isn't as the collector sends it
(a field of another type, say) by setting it aside: its sections are marked
incomplete and the report's coverage says so. That is a correct answer, not
a failure. What the analysis's guards catch beyond that (a builder or a
step that still raised) is turned into a gap too, so a real server's report
still comes out; the analysis harness sets `record_shapes.STRICT`, which
makes those raise, so they count as failures. A check that fails counts as
one as well, since its findings are missing.

## The harnesses

| Harness | What it reads | As the controller does in |
|---|---|---|
| `fuzz/stream.py` | The collector's stream: gzip, JSON Lines, the protocol's order, the bundle's summary | `checker.bundle_reader._Observer`, in each host's reader process, while a collection is stored |
| `fuzz/analysis.py` | A collection's records into events and the snapshot, the tool's own session marked, then every check over them with a threat pack in force, the score, the coverage and the official checks' targets; then again with the collection as the one before an honest one | `checker.analysis.parse_bundle` and `checker.assess.analyze` |
| `fuzz/lines.py` | The line parsers, fed lines directly: log messages into events by program, whole log lines through the event builder's sources (syslog and RFC 3339 headers, the journal's JSON, Exim's log, boots, web access and error logs), firewall rules (text and JSON), fail2ban's chains, PAM, sshd, sudoers, PHP, resolver, web server, Postfix, Exim and journald configuration, and the scan of shell startup files for history switched off | the snapshot and event builders, which call them line by line |
| `fuzz/packs.py` | Threat packs, the pack index, the key list, release manifests, and the minisign signatures and public keys that vouch for them; a pack that reads is then put in force over a made-up collection, with every check run | `checker.packs.format.read`, `pull.read_index`, `trust.read_key_list`, `signing.verify` and `public_key`, and `checker.releases.read_manifest`; then `checker.assess.analyze` |
| `fuzz/verify.py` | The distributions' package data: rpm headers and payloads (cpio), `.deb` archives (`ar`, tar), compressed streams (zstd, xz, gzip), Ubuntu's signed lists and package indexes, Launchpad's answers, a vault's folder listing, gpgv's status lines, armored keys | `checker.verify.rpm.Rpm.files` and `contents`, run whole against a made-up site; `checker.verify.deb.deb_files`, `decompress`, `packages_index`, `release_hashes` and `Ubuntu._copies`; `checker.verify.gpg._signer` and `dearmor` |
| `fuzz/advisor.py` | The AI advisor's answers for each of its four roles, the case's text read for words that address an AI, whitelist layer files, and path patterns | The roles' schemas and checks (`checker.advisor.roles`), `checker.advisor.proposals.judge`, `write_file` and `steering`, `checker.advisor.coverage.judge`; `checker.whitelist.read_layer`, `build`, `Whitelist.apply`, `check_pattern` and `path_matches` |

Each harness is a file in `fuzz/` with a `one_input(data: bytes)` function.
It may also have:

- `seeds()`, which makes its seed inputs: made up, never from a real server;
- `mutate(data, max_size, seed, mutate_bytes)`, a mutator that knows the
  input's shape (the stream's unpacks the gzip, changes records, repairs the
  counts and packs it again, so changed records get past the gzip and order
  checks);
- `MAX_LEN`, the longest input to build.

None of them imports atheris, so the test suite can run them.

The analysis harness uses the stream harness's mutator, adding its own
changes to the sources' text. Its seeds are made up. They hold the record
kinds the checks read most, not every one: the mutator changes records
but doesn't make new kinds, so a check whose kind is missing only ever sees
none. The tool's own session and the threat pack are made up too. What the
analysis needs from the store (the official checks' results, which compare
files with the packages' own, and earlier collections beyond the honest
one) isn't fuzzed here. The line-parser harness
is the fast one: fed lines, each parser gets far more inputs a second than
through whole collections, which is what finds a regular expression a
crafted line makes run for minutes.

The packs harness reads files of another standing. A pack, the index, the
key list and a release's manifest are each checked against a signature
before any of it is read, so of these files only the signature's own
parsing reads bytes from whoever serves the address or sits on the network
path. The harness fuzzes that parsing as it stands, and checks that no
signature is accepted but one a made-up key really made, over that file,
with that comment, for a key that is trusted. The files themselves are
fuzzed past the signature too, because a mistake in a signed file reaches
every site that pulls it: packs and the index go to their readers as the
tool hands them over once the signature has passed, and the key list and
the manifest, whose readers check the signature themselves, are signed by
the harness with a made-up key trusted for that one call. A pack that reads
is put in force over three made-up collections (a vulnerable Ubuntu host,
the same host fixed part-way through the pack's window, and a Rocky Linux
host), with every check run. Its mutator changes a file's values and shape
and writes it out again as YAML or JSON, puts in names the tool knows
(checks, snapshot sections, event types), and changes what a signature's
base64 holds, since bytes changed at random seldom get past the first
check. Inputs are at most 64 KiB, a quarter of what the readers take.
What isn't fuzzed here: the downloads themselves, the list of releases an
update check reads, the installer's own copy of the signature check, the
store that keeps packs in force and its records (`packs/state.json`), an
organization's own keys in the configuration, how a host's packs are
chosen, and a release's other files, which are checked by size and hash
only.

The verify harness reads what the off-server checks download. A mirror, or
whoever sits on the network path, writes some of it before anything vouches
for it: an rpm's first bytes (its headers are read to find the signature), a
vault's listing, Launchpad's answer. The rest is read after gpgv has
accepted a signature, or after a hash from a signed list has matched. The
rpm lookups run whole against a made-up site that serves the input, first
in part and then to the length the headers ask for, as the real downloads
go; the one call to gpgv is answered "good" for the length of the call,
since a real signature can't be made up and what is read after it is the
point. Its mutator takes a file apart (an rpm into its headers and payload,
a payload into its cpio entries, a `.deb` into its members and tar blocks),
changes a part, and puts it together again with the checksums and hashes
set right most times, so the change is read and not refused at the first
sum. The seeds' compressed parts are written by hand, as stored blocks, so
they are the same bytes whatever the compression libraries' versions.
An error these readers don't mean to raise, `checker.verify.Verifier`
reports as "couldn't check it" and asks again next time, the same as a
download that failed; a refusal of theirs (`PackageError`) it keeps for a
day. The first is what an unexpected error gives a mirror, and a mirror can
have it by refusing the connection, so one found here is an ordinary bug. The readers let a package unpack to as much
as 512 MiB, which a few kilobytes of zstd can reach and the fuzzer's memory
can't hold, so the harness lowers those limits to 4 MiB for each call; the
checks that enforce them are the same. What isn't fuzzed here: gpgv itself,
the downloads, an Ubuntu lookup run whole (its lists, index and package
each held to the one before), and the verifier's cache of results.

The advisor harness reads two kinds of file. An advisor's answer is written
by a model that has read the checked server's own text, so an intruder can
try to steer what it says: the answer is read as the tool reads it (the
role's schema, the role's check against the case), and then what the tool
does with it is run. A proposed whitelist rule is judged against the
findings of a made-up host and written to the proposal file, and the
harness holds each accepted rule to what `docs/advisor.md` promises of one,
with checks of its own written apart from the judge's: it hides exactly the
findings its proposal names, none of them critical; it hides nothing more
in the host's other assessments or its group's; it ends within 90 days, has
an id nothing else uses, names its findings' variant, is for no check
whose rules are made only by hand, and has a pattern only where two named
findings differ in their last part. None is accepted for a host assessed
High or Critical, with a chain, or whose case's text addresses an AI. A
test breaks the judge seven ways and expects the harness to notice each. A
whitelist layer is written by the operator, so a failure there is an
ordinary bug: it is read from disk as the tool reads it, merged with any
profile it names, and applied to the same findings, where a rule past its
end must hide nothing. A path pattern must match no path that isn't plain
and absolute, and a small one (three wildcards, a path of a hundred
characters) is matched a second time, as a regular expression. The mutator changes an
answer's or a layer's values and shape, most times to a word the tool knows
(a finding of the case, a check, a field a rule may name).

What isn't fuzzed here: the request to the model and its reply's envelope;
pseudonyms; storing an answer and showing it in a report or the web
interface; the web forms that approve a proposal; layers for a group or the
whole site merged under a host's. The made-up host has no reboot, package
install or new account, so maintenance windows, expected accounts and rules
that need another event (`correlated_with`) are read and merged but hide
nothing there. For the same reason some of the judge's checks have nothing
to work on: the host has no finding with an address, none already
suppressed, no two in one directory, and its critical findings all come
from checks whose rules are only by hand. The second review broke the tool
35 ways and the harness noticed 11; what it missed is listed in the plan's
note on this step.

The stream harness reads in the fuzzer's own process. What the reader
process adds around that (its pipe, its 512 MiB memory limit, its answer to
the controller) isn't fuzzed: the corpus test runs every stream input
through the reader process as well and checks it comes to the same status.
The fuzzer's memory limit is 2 GiB, so an input that needs more than the
reader's 512 MiB but less than 2 GiB isn't caught as a failure; such a
stream is sealed as broken when collected.

## The corpus

`fuzz/corpus/<harness>/` holds each harness's seeds (`seed-*`) and every
input that once made it fail (`fixed-*`), added once that failure's fix has
shipped.
`tests/test_fuzz_corpus.py` runs every one through its harness on every CI
run, on each Python version CI uses, within 5 seconds each, and checks each
`fixed-*` stream is still refused, as broken, with its reason, so a fixed
failure can't come back unnoticed. After changing a harness's `seeds()`, rewrite the files with
`scripts/fuzz.py --seeds`; a test checks they match.

## Running it

Fuzzing runs on the maintainer's machine only, never in public CI
(decision 2): an input that makes a parser fail is a way to blind the
checker, and CI logs on a public repository are public.

atheris has wheels for Python 3.12 to 3.14, so it has its own environment,
made once:

```
uv venv --python 3.14 .venv-fuzz
uv pip install --python .venv-fuzz/bin/python --only-binary atheris -e '.[fuzz]'
```

Then:

```
.venv-fuzz/bin/python scripts/fuzz.py                  # every harness, 10 minutes each
.venv-fuzz/bin/python scripts/fuzz.py stream --minutes 60
```

Failing inputs (`crash-*`, `timeout-*`, `oom-*`) and the inputs libFuzzer
keeps along the way go to `~/fuzz-findings/<harness>/` (`--findings` to
change it; it must be outside the repository). The committed corpus is only
read. To see a failure again, with its traceback (no atheris needed; within
the same 5 seconds and 2 GiB):

```
.venv/bin/python -I scripts/fuzz.py stream --replay ~/fuzz-findings/stream/crash-…
```

## When it finds something

A failure on input from a server is a weakness under AGENTS.md's rule: it
goes into a private security advisory (`SECURITY.md`) and is fixed in the
advisory's private fork. The failing input joins the corpus when the
advisory is published, never before: it shows how to cause the failure.
A failure on input only the operator writes is an ordinary bug, and so is
one on a file read only after its signature checks out (a pack, the index,
the key list, a release's manifest): nobody without the signing key can
cause it. Its fix and its `fixed-*` input go in one ordinary pull request.
