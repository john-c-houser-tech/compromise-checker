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
   - **The cost:** an intruder whose traces were all weak would also stay Low. Today four such
     traces from different checks would show as Elevated. The plan accepts that because a Low
     report still lists every finding, and weak traces of a real intrusion rarely come without a
     medium or stronger one.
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

## Steps (one pull request each, after the decisions)

1. **The ceiling** (both decisions): a cap kind `weak` in `scoring._apply_caps`, applied after
   the group and family caps, shown as `capped: weak` on the findings it cuts.
   - `SCORING_VERSION` 8, so stored analyses are scored again.
   - Docs: `docs/scoring.md` (Rules, Bands' worked examples, Tuning) and DESIGN.md §11.3.
   - Goldens regenerated, with what moved shown in the pull request.
   - The expected-failure mark comes off `test_a_first_check_shaped_like_a_production_web_server_comes_out_low`.
   - Tests: lows alone stop at the ceiling; a medium plus lows; a chain over lows keeps its bonus;
     an uncertain low counts at its halved weight inside the ceiling.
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
