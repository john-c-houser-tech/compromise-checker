# A time limit on each host's analysis (2026-12-06)

## Why

GHSA-385g-frwq-wq4j found patterns that a crafted line made run for hours, and one sudo-tagged
line of about 200 bytes, which any local user can write, stalled an analysis for days. 0.1.14
fixed every one found, and a test now times every pattern over long lines. Nothing stops the next
one nobody has found yet: one host's analysis can still hold up a scheduled run, and every host
after it, for as long as it runs. A limit is the backstop (John, 2026-12-06: "add a per-host
analysis time limit as a backstop").

## Decisions

- **D1. A process per host** (John, 2026-12-06). Each analysis runs in a process of its own,
  started for it, and killed when its time is up. An alarm in the same process was the other way:
  smaller, but it stops only code that checks for signals, works only on the main thread, and
  gives no memory cap. The PDF maker (checker/pdf_render.py) and the stream reader
  (GHSA-rxrq-m72j-wm7v) already work this way.
- **D2. 15 minutes by default, configurable** (John, 2026-12-06), as `analysis.minutes_per_host`,
  1 to 240. The worst honest case is the PAM check's whole download time for a run
  (`verify.seconds_per_run`, 600 seconds) plus the analysis itself, which takes seconds.

## How

- `checker/analysis_limit.py`: `analyze`, with `checker.assess.analyze`'s arguments, runs it in a
  spawned process and waits up to the limit; past it, kills the process and raises
  `AnalysisStopped`, an `EvidenceError` naming the limit. The child reopens the store from the
  path and address the parent's was opened with, and the evidence key from its text; the threat
  packs and whitelist are passed as they are. It sends back the assessment, or an error's type and
  text. The limit comes from the settings beside the store, as the store's own database address
  does.
- The PAM check's verifier can't be passed to another process: callers pass its settings and the
  run's download clock (`Verifying`), the child makes its own verifier, and tells the parent how
  much of the run's download time it used.
- Every caller analyses through it: `checker run` (checker/schedule.py), `checker analyze`
  (checker/cli.py) and the report's analysis when its stored one is out of date
  (checker/report.py), which `checker report` and the web interface use. A host stopped in a
  scheduled run is "not analysed (stopped after 15 minutes)", with an alert, and the run goes on
  to the next host, as with any other host that couldn't be analysed.
- Tests run analyses in their own process (`IN_PROCESS`, set in tests/conftest.py), so their fakes
  and patches apply; tests/test_analysis_limit.py runs the real child: the same assessment as in
  process, an analysis stopped at its limit, errors passed back, the download clock carried over.

## Not in this change

- A memory cap on the child. It would need its own decision on the cap.
- The collector, which has its own overall time limit on the server.

## As built

- 2026-12-06: as above. `Store` keeps what it was opened with (`opened_with`), for the child.
  The messages leave out the host, which every caller already prints beside them. The child is
  spawned, not forked, so it doesn't copy the parent's database connections or the web
  interface's threads.
