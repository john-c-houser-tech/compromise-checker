# Plan: how weak findings add up (2026-12-20)

## What happened

`plans/first-check-false-alarms-plan-2026-12-20.md` took the false alarms out of a production web
server's first check, which had come back Critical, 92%. Its last step, the measurement
(decision 5), built a case shaped like that server (`tests/test_first_check_shape.py`). Once the
four fixes were in, that case should have come out Low.

It came out **Elevated, 11.5%**. From the 2% prior alone the case is 9.4%, just under Low's 10%
edge. But the server also had three short, already-patched threat-pack exposures. They raise the
prior's log-odds by 0.23, to 2.5%, and that tips the case over the edge.

Every finding left in the case is a low one (ratio 1.5), from four checks:

- the removal of an earlier setup attempt's account;
- the operator's two mistyped sudo passwords;
- two logins at hours unusual for the operator, on the night of the setup;
- eth0 sending far more than it received. The finding's own summary calls that normal for a
  server that serves files.

Each is ordinary on a server people work on. Four of them, from different checks, add
4 × log 1.5 ≈ +1.6 to the log-odds.

The real server's report points the same way, as far as it can be read. Take out the fixed
findings (×5, ×4 and one ×1.5) and what's left of its 92% is about 27%, Elevated: two lows that
show, plus "5 more". John's run of `checker analyze` on that collection will give the real figure.

## Why

The model treats findings as independent: each adds its full log ratio. That holds well enough for
strong findings: a new key for root is rare on a clean server. It fails for weak ones. On almost
any server that has been up for a month, some low finding is close to certain, and so are several
together. So their combined ratio is far below the product of their ratios. Today the family cap
holds back one check firing many times, but nothing holds back many checks each firing once.

## What's already there

- `checker/scoring.py`: `BAND_RATIOS` (low 1.5), the group and family caps (`EXTRA = log 2`),
  `OVERRIDES` (none), `UNCERTAIN_WEIGHT`, `PROBABILITY_BANDS` (Elevated from 10%).
- DD.4 made the medium and low findings in a one-off window informational
  (`SCORING_VERSION` 7). That shows a band-wide rule can be right where it's about what clean
  servers look like.
- Chains (`checker/correlate.py`) add their bonus on top, once per chain, whatever the bands.

## Decisions (John's to make, one at a time)

1. **A ceiling for low findings together.**
   **Decided: yes, as recommended (John, 2026-12-20), asked as one medium finding's worth (log 4);
   decision 2 settles the size.** Recommended: everything the low findings add, after the group
   and family caps, is at most a fixed amount.
   - **What it gives:** low findings alone can't take a host out of Low, but they still add to
     anything stronger (decision 2 has the figures).
   - **Chains:** they keep their own bonus on top, so lows that tell one attack's story still count
     as that story.
   - **The cost:** weak findings weigh less together, whoever caused them. Chains keep a story
     told by several of them counting (decision 3).
   - **Not recommended:** per-check overrides for the four checks (the next server's weak findings
     will be others); a discount on the first check only (eth0's traffic and odd-hour logins come
     back at every check); raising Elevated's 10% edge (it moves every host's band, the strong
     findings' too).
2. **The ceiling's size.**
   **Decided: log 3, as recommended (John, 2026-12-20).** Recommended: log 3, changed from log 4 once the corrected measurement showed how little room
   log 4 leaves.
   - **log 4:** lows alone reach at most 7.5% from the 2% prior. With the case's 2.5% prior,
     they reach 9.3%, so any exposure a little larger than the server's would tip a clean server
     back to Elevated.
   - **log 3:** lows alone reach at most 5.8% from 2%, and 7.1% from 2.5%. They stay Low until an
     exposure raises the prior to about 3.6%.
   - **With a stronger finding, log 3 still counts lows:** a medium plus lows gives about 20%,
     Elevated (25% with log 4). A high plus lows gives about 55%, High (62% with log 4).
   - **log 2:** at most 3.9%, the same doubling the group and family caps allow. That would make
     lows count for little beside a medium.

3. **A chain for data gathered and sent out, in the same release.**
   **Decided: yes (John, 2026-12-20).** DESIGN.md §11.3 names a chain ending in an outbound
   transfer that wasn't built yet. Chains count above the ceiling, so it ships with it.
4. **What the chain takes.**
   **Decided: yes, as recommended (John, 2026-12-20).** Recommended: for one account, a large archive in a scratch place it owns (`net.transfer`
   `archive`) and a transfer tool it runs talking to a public address (`net.transfer` `tool`),
   within 24 hours of each other, in either order. Ratio 5, as the other chains.
   - **What it gives:** the two lows and the chain come to about 19%, Elevated, from the 2% prior.
   - **What it needs:** the archive finding names no account and no time today. It would gain
     the file's owner (`account:`) and its change time as when it was seen (the modification
     time when there's none), so `CHECKS_VERSION` goes up. Changed from the modification time,
     which a program can set back (John, 2026-12-20).
   - **What could set it off on a clean server:** a backup job that writes its archive to
     `/tmp` and sends it with `rsync` or `scp`. That reads as Elevated, and a whitelist rule for
     the job's archive path explains it.
   - **Not recommended:**
     - `net.peer`'s new destinations: they need a baseline, so a first check has none, and they
       name no account.
     - Matching the two steps across accounts: two different people's ordinary work would
       complete it.

5. **Chains of findings alone count for the tool's own account.**
   **Decided: yes, as recommended (John, 2026-12-20).** A chain with a login step still never
   counts for the account the tool signs in as, since its earlier visits' logins are in the logs.
   A chain of findings alone counts for it as for any account: the tool's own processes are
   never findings, and when it signs in as root, root is the account data would be taken with.

## Steps (one pull request each, after the decisions)

1. **The ceiling** (both decisions): a cap kind `weak` in `scoring._apply_caps`, applied after
   the group and family caps, shown as `capped: weak` on the findings it cuts.
   - `SCORING_VERSION` 8, so stored analyses are scored again.
   - Docs: `docs/scoring.md` (Rules, Bands' worked examples, Tuning) and DESIGN.md §11.3.
   - Goldens regenerated, with what moved shown in the pull request.
   - The expected-failure mark comes off `test_a_first_check_shaped_like_a_production_web_server_comes_out_low`.
   - Tests: lows alone stop at the ceiling; a medium plus lows; a chain over lows keeps its bonus;
     an uncertain low counts at its halved weight inside the ceiling.
1b. **The data-leaving chain** (decisions 3 and 4): the `archive` finding gains its owner and
   time, and `correlate.CHAINS` gains the chain.
   - `CHECKS_VERSION` goes up; DESIGN.md §11.3, `docs/scoring.md` (Chains) and `docs/checks.md`
     describe it.
   - Tests: the chain found for one account, in either order; not across accounts; not over
     24 hours; not for the tool's own account.
2. **The measurement again:** the shaped case comes out Low. John runs `checker analyze` on the
   real collection, and the result goes in this plan's as-built notes, with no server details.

Each goes through the agent review, then John's alternate-model review, and merges into dev.

## Not in this plan

- Recalibrating any band's ratio, or the prior.
- How threat packs raise the prior.

## As built

- **Step 1** (`feat/weak-findings-ceiling`): `WEAK_RATIO` (the low band's 1.5) and
  `WEAK_CEILING` (log 3) in `checker/scoring.py`. In `_apply_caps`, after the group and family
  caps, every counted finding with a ratio no higher than 1.5 adds at most log 3, scaled down
  evenly. A finding cut only by the ceiling is marked `weak`. `SCORING_VERSION` 8.
  The shaped case, with its exposure, is Low (7.2%). The detection and deploy goldens lose 0.97
  to 2.7 in log-odds and stay Critical, with their chains. The fresh ones don't move.
  After the agent review:
  - a low in a group a stronger finding leads no longer uses up the allowance;
  - the docs say lows alone stay Low only while the prior is under about 3.6%;
  - the report's caption names the ceiling;
  - tests were added for a maintenance-lowered medium, an uncertain medium, an override across
    the line, and order independence with lows.
- **Step 1b** (#472): `data-gathered-sent` in `checker/correlate.py`, ratio 5, 24 hours,
  either order, one account. An archive's finding names its owner and is timed by when it last
  changed. `CHECKS_VERSION` 50. With the archive and the tool alone, a clean server scores
  18.7%, Elevated. The agent review's and the alternate-model review's fixes are in the same
  pull request, and chains of findings alone count for the tool's own account (decision 5).
  The detection proof gained the scene and passed on Ubuntu 24.04, Rocky 9, Arch and Omarchy
  (John, 2026-12-20), with the chain found on each.
- **Step 2, first half:** with #470 and #472 on dev, the shaped case is Low (7.2%). The other
  half, John's `checker analyze` on the real server, waits for the release: the stored
  collection predates fixes that need a fresh one, so a fresh check after the release is the
  measure.
