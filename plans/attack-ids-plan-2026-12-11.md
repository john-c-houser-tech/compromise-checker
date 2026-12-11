# MITRE ATT&CK IDs on findings (2026-12-11)

Draft 2. Item 3 of the list drawn up after the outside evaluation of 0.1.6 (2026-11-26). John
chose it on 2026-12-11. All five decisions were settled by John on 2026-12-11, at the end.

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
- **A.4** Threat packs, after A.1 to A.3: an optional `attack` list on a pack's detections, a pack
  schema change, and the pack drafter filling it in.

## Decisions

All settled by John on 2026-12-11; each was the recommended choice.

1. **Which findings get IDs.** Compromise indicators, and exposures where a technique fits (for
   example, an application vulnerable to a threat a pack describes is T1190, Exploit
   Public-Facing Application). Hygiene findings, such as SSH passwords left on, get none:
   ATT&CK lists what intruders do, and hygiene is not a sign of one.
2. **Per check or per variant.** Per check, with a variant's own list where its variants mean
   different things (`ssh.login`'s `root_login` and `new_address`).
3. **Threat packs.** Core checks first (A.1 to A.3); packs in A.4 as a follow-up, since it
   changes the pack format and the drafter.
4. **Where they show.** The detail views and the JSON, not the fleet page or the summary line.
5. **The names file.** Generated from MITRE's data by a script, with a test that every ID the
   mapping names is in it and current.

Two more, settled by John on 2026-12-11 during A.1, after its review:

6. **Kinds for three checks.** `account.password` (by event), `process.executable` (by kind) and
   `persistence.changes`' added and changed files (by section) gained variants, so each finding
   gets its own techniques. This changes those checks, which the plan had said wouldn't happen;
   scores and existing whitelist rules are unaffected.
7. **Informational findings get none.** They show ordinary activity for completeness. The
   finding's final band decides (after whitelists and maintenance windows), which A.2 has to
   respect.
8. **Plain text in the reports.** The HTML and PDF reports show each ID with its name but no
   link: a report links to nothing outside it, and that rule stays. The web interface links each
   ID to MITRE's page, and `docs/checks.md`'s table links them all (John, 2026-12-11).

Three more, settled by John on 2026-12-11 before A.4, each the recommended choice:

9. **Packs may name any current Linux-relevant technique.** The names file holds every
   technique in the release that isn't revoked or deprecated and lists Linux, Containers, IaaS
   or PRE among its platforms (about 500), not only those the core mapping uses. A pack naming
   anything else is refused when it is loaded.
10. **A threat-level list for exposures.** A pack has one optional `attack` list for its threat
    as a whole (what exploiting it is), given to its exposure findings that say the host is or
    was exposed: vulnerable, a mitigation not in place, exposed while the threat was active, a
    service still running code from before the fix. Findings that only say a version couldn't be
    judged get none. Each of the pack's own detections has its own optional list for the
    compromise findings it raises.
11. **Live packs wait for a release.** The tool refuses a pack with fields it doesn't know, so
    the checker reads the new fields first (A.4a), the drafter learns to fill them in (A.4b),
    and the live packs gain IDs as new versions only after a checker release that reads them
    is out (A.4c).
