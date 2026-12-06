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
- **D3. A stopped collection is left out of later comparisons, and the gap is noted** (John,
  2026-12-06). The store records that the collection's analysis was stopped. Later analyses of
  the host leave it out as the previous collection, the baseline and a source of earlier events,
  and their reports say the collection from that date was left out because its analysis was
  stopped. Keeping what was read before the stop was the other way; a partial read can't be
  trusted.
- **D4. A time budget for the whole run** (John, 2026-12-06). The scheduled unit is stopped after
  4 hours, and a stopped run writes no report and sends no notification. So:
  - no new analysis starts once the run is 3 hours old; hosts not reached are "not analysed: the
    run's time ran out" and go first next run;
  - a host whose analysis was stopped in the last run goes to the back of the line;
  - `analysis.minutes_per_host` is 1 to 60 (was 1 to 240). The worst honest case is about 11
    minutes.
- **D5. A stopped host has its own status, with an alert every time, and no band** (John,
  2026-12-06). The alert says the analysis was stopped after N minutes, that someone in control of
  the server can make a collection take this long, and to check the server. The store keeps the
  stop, so the fleet and host pages show "analysis stopped" in place of the last band. A fixed
  band was the other way; it would claim evidence the checker didn't find.
- **D6. A stop is also kept with an earlier collection when most of the time went into reading
  it** (John, 2026-12-06): half the limit or more, where an honest read takes seconds. That
  collection is then left out like any stopped one, so a slow earlier collection, read again
  after a parser change, doesn't stop every later analysis. Blaming only the collection analysed
  was the other way.

## How

- `checker/analysis_limit.py`: `analyze`, with `checker.assess.analyze`'s arguments, runs it in a
  process of its own and waits up to the limit; past it, kills the process, keeps the stop in the
  bundle's custody (`analysis stopped`, with the limit) and raises `AnalysisStopped`, an
  `EvidenceError` naming the limit. The child is started as the stream's reader is:
  `python -I -c <program> <package folder>`, so nothing in the folder it was started from or in
  the environment is imported into a process that holds the evidence key. The job (the store's
  path, address and mode, the evidence key's text, the threat packs and whitelist as they are)
  goes to its stdin, and the answer comes from its stdout, each a pickle behind its length. It
  ignores Ctrl-C and stop signals (the parent kills it), and ends when its stdin does, so it
  doesn't outlive a parent killed outright. A job made by another version is refused, since the
  checker may have been updated during the run. Database errors come back in the words
  `checker.cli` uses for them. The limit comes from the settings beside the store, as the store's
  own database address does.
- The PAM check's verifier can't be passed to another process: callers pass its settings and the
  run's download clock (`Verifying`), the child makes its own verifier, and tells the parent each
  use of the run's download time as it's made, so it counts even when the child is stopped.
- A stopped bundle (D3): `Store.stopped` lists a host's bundles stopped since they were last
  analysed, and `checker.baseline.usable_bundles` leaves them out, so they aren't the previous
  bundle, a source of earlier events or a new baseline. An automatic baseline that was stopped
  later is chosen again. The analysis after it notes the gap, and a report on the host notes each
  newer stopped collection first. An analysis of the bundle that finishes makes it usable again.
- The run (D4): `checker.schedule.ANALYSIS_DEADLINE` (3 hours) and `ANALYSIS_ENDS` (3.5 hours, the
  latest an analysis under way may run, so the report and notification have half an hour). The
  run's state keeps the hosts not reached and those stopped, for the next run's order.
- The status (D5): the scheduled run's alert (`stopped_alert`), `FleetHost` state
  `analysis_stopped` with the limit and the band before it, shown first on the fleet page and by
  `checker fleet`. `checker report --all` leaves out a host whose analysis, needed again, is
  stopped, and names it.
- Every caller analyses through it: `checker run` (checker/schedule.py), `checker analyze`
  (checker/cli.py) and the report's analysis when its stored one is out of date
  (checker/report.py), which `checker report` and the web interface use. A host stopped in a
  scheduled run has its own alert (D5), and the run goes on to the next host.
- Tests run analyses in their own process (`IN_PROCESS`, set in tests/conftest.py), so their fakes
  and patches apply; tests/test_analysis_limit.py runs the real child: the same assessment as in
  process, an analysis stopped at its limit, errors passed back, the download clock carried over.

## Not in this change

- A memory cap on the child. It would need its own decision on the cap.
- The collector, which has its own overall time limit on the server.
- `checker events` and `checker baseline` still read a bundle in the command's own process when
  its stored reading is missing. A person runs those, and Ctrl-C stops them.

## As built

- 2026-12-06: as above. `Store` keeps what it was opened with (`opened_with`), for the child.
  The messages leave out the host, which every caller already prints beside them. The child is
  spawned, not forked, so it doesn't copy the parent's database connections or the web
  interface's threads.
- 2026-12-06, after the two reviews (correctness and attacker's side), with D3 to D5: the child
  is started isolated, as above, in place of a spawned `multiprocessing` process, which put the
  folder `checker` was started from first on its import path. Its download time is reported as it
  goes, it ends with its parent, a newer version refuses an older job, database errors are worded
  as before, the store is reopened read-only if it was, and unreadable YAML settings fall back to
  the default limit. Tests stop an analysis part-way (with the real child and a slow analysis), end
  the parent outright, plant modules in the folder and the environment, and cover the run's order
  and deadline, the fleet's status and the report's notes. The child exits with `os._exit` once
  it has answered: the interpreter's own exit aborted while the thread watching stdin held its
  buffer's lock.
- 2026-12-06, after the re-review: `Store.stopped` reads rows by name, as PostgreSQL's rows are
  mappings (it found nothing there before). A stop is also kept with an earlier bundle the child
  was reading when it was stopped (`checker.analysis.READING` tells the parent), so a previous
  bundle or baseline read again after a parser change is left out too, not only the bundle
  analysed. A host stopped last time stays last when the run's time runs out before it, so
  stalled hosts don't take turns at the front with the others. `checker report --all` and
  `checker analyze --all` name a host whose every collection was stopped (`OnlyStopped`), and
  `checker analyze` names newer stopped collections. The job is written whole, the parent waits
  with `selectors` (no limit on file descriptor numbers), the child opens the database the
  parent found, and SQLite gets an index on custody's action. Full bar on SQLite, and both CI
  test jobs on a scratch PostgreSQL 18.
- 2026-12-06, after the second re-review: an earlier bundle is blamed for a stop only if the
  child had been reading it for half the limit or more, where an honest bundle takes seconds.
  Otherwise a collection that used almost all the time itself could have an honest earlier one
  (its baseline, say) blamed and left out, and the baseline chosen again from newer collections.
  Stopped hosts take turns at the back: the one that waited longest goes first among them, a
  stopped host the run didn't reach (or couldn't collect from) keeps its place there, and the
  others always go ahead of them. A stall in a check, not in reading a bundle, is blamed on the
  bundle analysed only: the patterns found slow so far were all in the parsers, where the next
  is most likely too. The advisor's list of hosts leaves out a host whose every collection was
  stopped, since it has no analysis to advise on.
