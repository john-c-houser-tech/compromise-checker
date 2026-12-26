# Findings that can't be flooded — 2026-12-25

> **Status: BUILT, 2026-12-25**, in private until released (draft advisory
> GHSA-3fr7-2c7q-qgr5).

**Goal:** whoever controls a server controls how much it logs. A flood of
harmless lines must not keep the one that matters out of a finding, off its
card, or past a whitelist rule.

## Decisions (John, 2026-12-25)

1. **Which events a finding lists.** Still 50 at most: the most serious first,
   then one of each different command, path or recipient, with places for the
   first and newest. For web, mail and threat pack findings.
2. **The worst first** on the card, in what the advisor gets, and in a web
   command finding's example.
3. **What's left out is said:** "50 of 200 logged events are listed, the most
   serious first."
4. **The whitelist is strict.** A rule that needs a matching event
   (`correlated_with`) never hides a finding that leaves events out. Logins at
   unusual hours are all listed, so real deploys stay hidden.
5. **A command only read in part.** A web account's shell command that the
   collector cut, and that isn't already flagged, is a medium finding: "A web
   account ran a command too long to read in full". Not high: some sites run
   very long commands.

## As built

- `checker/checks/citing.py` chooses the events, `look` in
  `checker/checks/web.py` says how serious each is, and `Finding.uncited`
  counts the rest. Checks version 57. No golden rating, band or score moved.
- Also in that order: web attack findings' example, refused `sudo` commands and
  logins from new addresses. "A login succeeded after repeated failures" lists
  the login first.
- **Known limits:** more than 50 different commands that look equally serious
  still leave some out, and the count says so. The card shows five. A long
  command is cut when shown.
- Reviews: one agent review and its re-review, then an alternate-model review
  with no blocking findings.
