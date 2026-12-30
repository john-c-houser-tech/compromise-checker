# Dating a fix rightly after an Ubuntu release upgrade (2026-12-29)

Approved by John on 2026-12-29, with both decisions at the end settled as recommended.

## The problem

A threat pack lists which package versions were vulnerable, separately for each Ubuntu release. The
checker uses that list, with the server's package history, to work out how long a server was exposed
before its fix arrived (`checker/packs/exposure.py`). The longer that was, the higher the estimate
starts.

A real server was upgraded from Ubuntu 24.04 to 26.04 on 2026-12-29. All three threats had been fixed
within days in October. The checker (0.3.11) then dated the fixes much later:

| Pack | Exposed, really | Exposed, says the checker |
|---|---|---|
| `php2shell-2026-10` | 3.8 days, 5% of the window | 70.8 days, 100% |
| `brotli-2026-10` | 6.3 days, 9% | 68.8 days, 100% |
| `ca-certificates-2026-10` | 1.3 days, 2% | 43.3 days, 61% |

Three things follow, for anyone who upgrades a server that way:

- The prior goes from 2.4% to 16.9%, the most that packs may add. This server reads 37% (Elevated),
  where 7% (Low) is right. It stays high for as long as the package history is kept and the window is open.
- The report tells people they were exposed for months, and the pack's advice for an exposed server is
  to replace its secrets.
- A new baseline doesn't help, because this isn't a finding.

It errs towards alarm: it hasn't been seen to hide anything.

## The cause: two faults

1. **Old versions are judged by the new release's list.** `_judge_packages` keeps only the entries for
   the release the server has now. The history still holds 24.04's versions. By 26.04's list the fixed
   24.04 builds of PHP and brotli are "can't judge", and the fixed ca-certificates build is
   "vulnerable". `_arrival` then starts again at the next version it can call fixed.
2. **Removing a package forgets when it was fixed.** In `_arrival`, a removal has no version, which
   isn't "fixed", so the date is dropped. A fixed package removed and later installed again, still
   fixed, is dated to the second install. People are advised to remove outside packages before a
   release upgrade, and this server's PHP was. This one doesn't need a release upgrade to happen.

A trial on the server's own package log, outside the repository, with the present packs:

| Change tried | PHP | brotli | ca-certificates | Estimate |
|---|---|---|---|---|
| None | 100% | 100% | 61% | 38% |
| Fault 1 only | 100% | 9% | 2% | 25% |
| Fault 2 only | 100% | 100% | 61% | 38% |
| Both | 5% | 9% | 2% | 7% |

So both have to be fixed. The estimates are worked out from the scoring formula, for a check whose
only other findings are the usual low ones. The real check read 37%.

## The fix

### 1. Judge each old version by the release it was installed on

- **When the release changed** comes from the history that is already collected: `base-files` is the
  package that holds Ubuntu's release name, and each release has its own version of it (see As built).
  A small table in the code maps them. Nothing new is collected from servers.
- **The version installed now** is judged by the release the server has now, exactly as today.
- **An older version** is judged by the release the server had when that version was installed.
- **On the day of the upgrade itself**, packages change shortly before and after `base-files` does. A
  version installed within a day of it is judged by both lists. A list that doesn't cover the version
  has no say, and if both cover it the worse answer stands.
- **Earlier collections** (the previous check and the baseline) are judged by the release each one
  recorded for itself. `assess.py` passes that along with their packages.
- **If the release can't be told** (no `base-files` change in the history, a number the table doesn't
  have, a history cut short), everything is judged as today. (The draft said the exposure could then
  only come out too long. That isn't so: see As built.)

This applies in all four places that judge an old version: `_arrival` (two), `_vulnerable_before` and
`_removed`.

### 2. Keep the fix's date across a removal

A removal keeps the date if the version removed was fixed. The date is still dropped when:

- the version removed was vulnerable or can't be judged;
- what is installed next is anything but fixed.

## What must not change

A vulnerable version must never come out as fixed. The risk is in choosing the wrong release's list, so:

- the installed version's verdict, and so "vulnerable now", isn't touched;
- a version counts as fixed only by an entry that covers that very version;
- an intruder with root can rewrite dpkg's log, and could already use that to shorten the exposure.
  The new rule reads one more line of the same log and gives them nothing they lacked. The exposure
  only sets where the estimate starts: no finding is hidden or lowered.

## Tests

In `tests/test_pack_exposure.py`, each failing on today's code unless marked:

1. The three packages as they really went, with made-up times: fixed on 24.04, upgraded, right dates.
2. PHP removed before the upgrade and installed again after it.
3. A fixed package removed and installed again with no release upgrade.
4. Never fixed on 24.04, fixed only by the upgrade: dated to the upgrade (passes today, must stay).
5. Vulnerable, removed and purged, then installed again fixed: exposed until the removal, or until
   the second install when part of the history is missing or it wasn't purged (must stay).
6. Fixed, removed, then a vulnerable version installed: still exposed (must stay).
7. A downgrade to a vulnerable version before the upgrade: the date starts again (must stay).
8. Versions installed on the day of the upgrade, before and after `base-files`, including a pack whose
   entry covers every version (`*`), where the worse answer stands.
9. 22.04 to 24.04 to 26.04 in one history.
10. No `base-files` line, an unknown number, a history cut short: the same as today (must stay).
11. An earlier collection made on the old release.
12. RHEL family, Arch and Omarchy: unchanged (must stay).

Then the whole suite, lint and format, and the golden reports, which shouldn't change. If one does,
the reason goes in the pull request.

## Steps

One pull request into `dev`:

1. The tests above, then the change in `checker/packs/exposure.py` and `checker/assess.py`.
2. `CHECKS_VERSION` goes to 62, so stored results are worked out again after the update.
3. Docs: "Exposure's end" in `docs/packs.md`, the rules at the top of `exposure.py`, a tuning note in
   `docs/scoring.md`, and `CHANGELOG.md`.
4. At least two independent reviews. One is asked only to find a way to make a vulnerable version
   come out as fixed.
5. An alternate-model review, then John merges.

No change to the collector, the packs, the policy or what is stored, so no read-only proof is needed.

**After the release that carries it:** update the laptop, then "Work it out again" for the upgraded
server. It should read about 7%, with PHP's exposure ending in October. If it doesn't, the fix isn't done.

## As built (2026-12-29)

- **The table holds whole versions, not first numbers.** The draft had 12, 13 and 14 standing for
  22.04, 24.04 and 26.04. Launchpad's records show that isn't so: 24.10 came out with `13.3ubuntu6`
  and 25.10 with `14ubuntu3`. What each release came out with is its own: `12ubuntu4` (22.04),
  `13ubuntu10` (24.04), `14ubuntu6` (26.04) and `14.2ubuntu2` (26.10), and updates add `.1`, `.2`
  and so on. Packs have entries for these four. A new release needs a line here when packs first
  cover it; until then it works as before.
- **The changes of release have to follow on from each other** and end at the release the server has
  now. Otherwise some are missing or untrue, and everything is judged as before.
- **A version whose own install isn't in the history** is judged like one from the day of the upgrade:
  by every release it can have come from, the worst answer standing.
- **A package the old release's entries don't name** is judged as before.
- **A removed package keeps its date only if nothing else the pack covers was there vulnerable** when
  it came back, by the history or by a collection made while it was away.
- **Something it was hiding.** A vulnerable package that the upgrade took away, and that the new
  release's entries don't name (24.04's `php8.3-fpm`, where 26.04 has `php8.5-fpm`), wasn't counted
  at all. It now counts as exposed until it was removed. So "it hasn't been seen to hide anything",
  above, was wrong.
- **A log made to be slow to read** is limited: past 9 changes of release, or 20 returns of removed
  packages in all, the cautious answer is given.

What the first review found, all fixed with tests:

- A log line dated at the end of what a date can hold (year 9999) stopped the whole analysis.
- A log that starts with the server's making has `base-files` installed with nothing before it. That
  counted as an unknown release, so packages from the server's image were still dated wrongly.
- dpkg writes a line twice when it's stopped and tries again. That made the changes of release look
  as if one was missing.
- The limit on returns was for each package, so many made-up architectures got round it.
- Purging the settings a removed package left behind counted as removing it that day. That was so
  before, but judging old versions rightly would have brought it to upgraded servers.
- Eight parts of the change could be broken with no test failing. Now each has a test that fails.

What the second review found (it looked only for exposures that come out too short), fixed with tests:

- **A package fixed late in the window, then removed by the upgrade, counted as no exposure.** Only the
  removal of a vulnerable version was counted. Before this change such a removal was counted by
  accident. Now a package that isn't installed counts until it was fixed or removed, by dpkg's and pacman's logs.
  If it was fixed before the log says anything of it, on an upgraded server, it counts until the log
  starts, said as "at the latest".
- Another package that was vulnerable, fixed and removed while the first was away was missed.
- One architecture's removal hid another's vulnerable package.
- A removal kept the fix's date even when part of the history couldn't be read. Now it doesn't.
- A 26.04 build installed more than a day before the upgrade was judged by 24.04's entries alone. Now a
  version that names another release is judged by that one too.

What the third review found, reading the rework, fixed with tests:

- A vulnerable package removed before the log starts, inside the window, was missed where the log still
  named its version. It counts until the log starts, "at the latest".
- A package already fixed when the log starts, then removed and installed again, was dated to an
  ordinary update. It is now dated to the log's start, "at the latest".
  The same goes for one whose first line in the log is its removal (the fourth review, by another
  company's model, found that shape).
- A log that starts with the server's making (its first lines install `base-passwd` and `base-files`)
  has nothing before it to be exposed, so what the server's image already had fixed, or had removed,
  counts for nothing (the fourth review).
- Purging the settings of a package that was long gone counted as removing it that day. dpkg always
  logs the removal of an installed package, so a purge with none before it takes only settings.
- A version installed after the change of release was held to the old release's entries where those
  cover every version. Now the new release's decide, if they cover it.
- A package that went from "all" to one architecture left its old version behind in the check.
- The report gave the log's start as the package's last install or update.

A random check followed: histories made up at random, against a separate simulation of the truth. In
over a million with the whole history, none came out shorter than the truth.

Not fixed here: a vulnerable package of the old release that is still installed, and that the new
release's entries don't name, reads as not affected. dnf's history doesn't name the version before an
update, so on the RHEL family a package fixed and later removed isn't counted. A package that was
fixed when the log starts, and never removed, is dated to its first logged update, which is later than
the truth. All three were so before this change.

Known, and as before: when the release can't be told, a vulnerable package that only the old release's
entries name, and that the upgrade took away, isn't counted. And a package removed while vulnerable
without being purged, then installed again fixed, counts as exposed until the second install.

## Decisions (John, 2026-12-29)

1. **Ubuntu only for now.** An in-place upgrade from RHEL, Rocky or AlmaLinux 9 to 10 probably has
   fault 1 too, but this hasn't been seen or tested, and how its upgrade tool records the packages in
   dnf's history isn't known here. Ubuntu now, and an issue for the RHEL family. Until
   then it works as today, too long rather than too short. Fault 2 is fixed for every system.
2. **The next ordinary release (0.3.12) carries it.** It's a false alarm, not a security problem, so
   it doesn't need a release of its own.
