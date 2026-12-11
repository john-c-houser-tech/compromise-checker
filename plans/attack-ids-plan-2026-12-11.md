# MITRE ATT&CK IDs on findings (2026-12-11)

Draft 1. Item 3 of the list drawn up after the outside evaluation of 0.1.6 (2026-11-26). John
chose it on 2026-12-11. Five decisions are open, at the end.

## The problem

Security teams describe what an intruder did in MITRE ATT&CK's terms: a technique ID such as
T1098.004 (SSH Authorized Keys) or T1053.003 (Cron). Their tickets, playbooks and other tools
use those IDs. A finding from the checker today says what it saw in its own words only, so
someone who wants to file it, search for it or compare it with their other tools has to work
out the technique themselves.

## What changes

- **Each finding names the techniques it is evidence of.** A new field, `attack`: a short list
  of technique IDs, usually one, at most three. A finding with no fitting technique has an
  empty list.
- **The mapping lives in one place**, `checker/attack.py`: check id (and variant, where
  variants mean different techniques) to technique IDs. Checks themselves don't change.
- **The names come from MITRE's own data.** A script reads MITRE's published ATT&CK data
  (enterprise, v20.1) and writes a small file of only the techniques the tool uses: ID, name,
  tactic. A test fails if the mapping names an ID that isn't in it, or one MITRE has revoked
  or deprecated. Moving to a new ATT&CK release is: run the script, read what changed.
- **Where they show:** the report's JSON, a finding's detail in the HTML report, the PDF and
  the web interface (the ID with its name, linked to attack.mitre.org), and a table in
  `docs/checks.md`. Not on the fleet page or in a finding's one-line summary.
- **Scores don't change.** The IDs describe a finding; they play no part in its band or ratio.

## What this doesn't claim

The IDs say which technique a finding is a sign of. They don't claim the tool detects that
technique in general, and the docs say so. There is no coverage map ("we cover N% of
ATT&CK"): one would overstate what a check that sees one trace of a technique can do.

## Steps

- **A.1** The names script, the vendored names file, `checker/attack.py` with the mapping for
  all 71 checks, its tests. One PR; the mapping table is in the PR for John to read.
- **A.2** The `attack` field on findings and in the report JSON (`docs/report-json.md`), with
  the golden reports updated.
- **A.3** Showing them: HTML report, PDF, web interface, `docs/checks.md`.
- **A.4** (if decided) Threat packs: an optional `attack` list on a pack's detections, a pack
  schema change, and the pack drafter filling it in.

## Decisions

1. **Which findings get IDs.** Recommended: compromise indicators, and exposures where a
   technique fits (for example, an application vulnerable to a threat a pack describes is T1190,
   Exploit Public-Facing Application). Hygiene findings, such as SSH
   passwords left on, get none: ATT&CK lists what intruders do, and hygiene is not a sign of
   one.
2. **Per check or per variant.** Recommended: per check, with a variant's own list where its
   variants mean different things (`ssh.login`'s `root_login` and `new_address`).
3. **Threat packs.** Recommended: core checks first (A.1 to A.3); packs in A.4 as a follow-up,
   since it changes the pack format and the drafter.
4. **Where they show.** Recommended: as above, the detail views and the JSON, not the fleet
   page or the summary line.
5. **The names file.** Recommended: generated from MITRE's data by a script, as above.
   Otherwise the IDs and names are typed by hand, with nothing to catch a revoked one.
