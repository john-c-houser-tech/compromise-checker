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

## The harnesses

| Harness | What it reads | As the controller does in |
|---|---|---|
| `fuzz/stream.py` | The collector's stream: gzip, JSON Lines, the protocol's order, the bundle's summary | `checker.bundle_reader._Observer`, in each host's reader process, while a collection is stored |

Each harness is a file in `fuzz/` with a `one_input(data: bytes)` function.
It may also have:

- `seeds()`, which makes its seed inputs: made up, never from a real server;
- `mutate(data, max_size, seed, mutate_bytes)`, a mutator that knows the
  input's shape (the stream's unpacks the gzip, changes records, repairs the
  counts and packs it again, so changed records get past the gzip and order
  checks);
- `MAX_LEN`, the longest input to build.

None of them imports atheris, so the test suite can run them.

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
A failure on input only the operator writes is an ordinary bug.
