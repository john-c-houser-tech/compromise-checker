# Web UI design review — 2026-12-10

## Purpose and scope

A design review of Compromise Checker's web interface, focused on usability,
readability, and accessibility. This is a review only: no application code,
templates, styles, or existing documentation were changed.

The review used:

- the supplied light, dark, phone, server, evidence, and known-threat
  screenshots in `docs/screenshots/`;
- the shared templates in `checker/web/templates/`, especially navigation,
  fleet, server, evidence, threats, checks, setup, and management forms;
- `checker/web/static/style.css` and the interface wording in
  `checker/web/wording.py` and `checker/web/finding_words.py`;
- the intended audience and no-script approach described in `DESIGN.md`,
  `docs/web.md`, and `plans/look-build-plan-2026-11-03.md`.

This is not a WCAG conformance certification. It combines visual and static
review with direct contrast calculations. Keyboard behavior, browser zoom,
screen-reader output, and composited color states still need hands-on testing.
No live server or real evidence was used.

## Executive summary

The interface already has a strong foundation: it leads with a plain answer,
uses a distinctive but restrained visual identity, explains uncertainty, and
does not rely on color alone. The sampled text colors comfortably meet WCAG AA
contrast requirements in both themes.

The main opportunity is to make the interface as effective at **triage** as it
is at **disclosure**. A small, clean fleet is easy to understand, but the demo's
compromised server presents 51 findings as a long sequence of similarly styled
cards. On a phone, the summary consumes the first viewport without showing a
server, and part of the main navigation is hidden in an unmarked horizontal
scroller. These choices make the highest-risk moments harder to scan.

Recommended priorities:

1. Bring the first actionable server into the phone's initial viewport and make
   every navigation destination discoverable.
2. Add progressive disclosure and navigation for large sets of findings and
   evidence, without hiding uncertainty or accepted findings.
3. Present the estimate, its coverage, and its freshness as one coherent answer;
   use one stable severity vocabulary across pages.
4. Replace the three-second full-page refresh on a running check with a
   non-disruptive way to follow progress.
5. Add a skip link and improve error-to-field associations and other keyboard
   and screen-reader details.

## What already works well

- **Answer-first hierarchy.** The fleet headline, action, server verdict, and
  estimate appear before detailed evidence (`fleet.html.j2`, `host.html.j2`).
- **Plain-language safeguards.** The interface repeatedly distinguishes an
  estimate from proof and explains missing coverage. This is especially
  important for the intended non-specialist audience.
- **Status is not color-only.** Verdicts, badges, icons, labels, counts, and
  finding identifiers accompany color. Decorative SVGs are hidden from
  assistive technology, and the visual severity strip has hidden text in the
  finding heading (`host.html.j2:75-83`).
- **A coherent visual system.** Atkinson Hyperlegible, generous line spacing,
  restrained radii, and consistent cards make the product feel unified. Green
  remains the brand color rather than a substitute for a reassuring result.
- **Good sampled contrast.** Direct calculations for the solid color pairs in
  `style.css` found no sampled text pair below AA:

  | Pair | Contrast |
  | --- | ---: |
  | Light body text on page | 15.15:1 |
  | Light secondary text on page | 6.18:1 |
  | Light secondary text in headline band | 5.13:1 |
  | White text on the main green button | 6.29:1 |
  | White text on the elevated/amber status | 4.92:1 |
  | Dark body text on page | 16.49:1 |
  | Dark secondary text on page | 8.28:1 |
  | Dark status text on page, lowest sampled | 8.27:1 |

  Preserve this strength when introducing tints or additional status styles.
  These calculations do not replace testing every rendered state.
- **Useful baseline accessibility.** Pages have a main landmark and generally
  orderly headings; form controls have labels; focus is visible; primary
  buttons have a 44px minimum height; and `aria-current` identifies navigation
  and filters.
- **Responsive intent.** Server rows reflow rather than retaining a desktop
  grid, tables have their own scroll containers, and long names can wrap.
- **No-script resilience.** Native links, forms, and `details` elements provide
  a solid base. Most recommendations below can retain that approach.

## Prioritized recommendations

### P1 — Make the phone view action-first and navigation discoverable

**Observed.** In `fleet-phone.png`, the 390px-wide initial viewport contains the
headline, caveat, actions, and summary counts, but no server row. The top
navigation shows Servers, Checks, and Known threats; Manage, Activity, and
Sign-in security are off to the right with no visible indication that more
items exist. The CSS deliberately makes the navigation a horizontal scroller
(`style.css:191-203`).

**Why it matters.** During an incident, the most important object—the server
that needs action—should not be below a large explanatory panel. Hidden
navigation also makes core tasks hard to discover, particularly for new users
and people who do not realize the row can scroll.

**Recommendation.**

- Use a compact phone summary: headline, highest-priority action, and a small
  status count row. Move the longer estimate caveat into a native disclosure.
- Reduce phone-only vertical spacing and consider hiding the decorative
  lighthouse at this size; keep it where space permits.
- Show the first critical server or a clear "View shop-web-1" action in the
  initial viewport.
- Replace the unmarked scroller with a wrapping navigation or an explicitly
  labelled "More" destination. If horizontal scrolling remains, add a visible
  overflow cue and ensure keyboard focus reliably reveals off-screen items.
- Avoid duplicating the same status filters in both the summary and filter row
  on a small screen.

**Acceptance check.** At 390px by 844px and at 400% zoom, a user can identify
and open the most urgent server immediately, and can discover every navigation
destination without guessing that an area scrolls.

### P1 — Add triage and orientation to long finding and evidence lists

**Observed.** The server screenshot leads with "Signs of a break-in (51)" and
then presents full cards in one sequence. Adjacent findings repeat the same
long explanation and remediation. The evidence page similarly lists each
finding in full (`host.html.j2:71-94`, `evidence.html.j2:16-39`). There is no
in-page finding navigation, search, or compact overview.

**Why it matters.** Equal visual weight makes 51 items feel like 51 separate
incidents. Repetition hides relationships, increases scrolling, and makes it
difficult to return to a finding mentioned by the AI advisor or a colleague.

**Recommendation.**

- Open with a compact triage list: stable F-number, short finding title,
  severity, new/unchanged state, and a link to details.
- Group related or repeated findings by attack story, affected account/path,
  or finding type. Show a count and representative example, with all members
  still expandable. Do not collapse distinct evidence into a count alone.
- Provide native anchor links between a finding and its evidence, plus "Back to
  findings" and "Back to top" links on long pages. Use stable F-number anchors,
  not a position that changes when sorting changes.
- Add server-rendered filters for severity, new findings, and category when the
  result set is large. Keep "Hidden as accepted" and "Couldn't be checked"
  reachable from the same overview.
- Repeat the key incident action before the long list, not only in the headline
  band.

**Acceptance check.** In the 51-finding demo, a new user can explain what the
main incident is, reach the first new critical finding, and jump to its evidence
in a few interactions without scrolling past every card.

### P1 — Present probability, band, freshness, and coverage as one answer

**Observed.** "100%" and "chance of a break-in" are visually dominant, while the
estimate caveat, stale-result notes, and coverage gaps appear elsewhere
(`fleet.html.j2:80-86`, `host.html.j2:19-28`). The precision of values such as
2%, 16%, and 100% can read as measured certainty even though the documentation
correctly describes a model estimate.

The interface also uses several vocabularies for related concepts: Critical /
High / Elevated / Low in the model, Strong signs / Warning signs / No strong
signs in fleet filters, and Very serious / Serious / Worth a look / Minor on
findings (`wording.py:20-50`, `finding_words.py:633-644`).

**Why it matters.** Users may either over-trust 100% or dismiss a low percentage
without noticing missing logs and stale data. Multiple labels make it harder to
connect a fleet filter, a server verdict, a finding, and a report.

**Recommendation.**

- Make the plain-language band the primary visual result and the number a
  labelled secondary detail: for example, "Critical — strong signs" followed by
  "Model estimate: 100%".
- Put checked time and a short coverage state beside the estimate. A result
  with gaps should visibly say "2 coverage gaps" or "Partial check" next to the
  number, not only farther down the row or page.
- Link to a short in-product explanation of what the estimate means and what
  can make it misleading. This is a presentation recommendation, not a request
  to change scoring.
- Keep plain-language explanations, but pair them with one stable band name
  everywhere. Use the same term in filters, finding headers, reports, and AI
  references.

**Acceptance check.** Users can distinguish "unlikely based on good coverage"
from "low estimate, but the result is stale or incomplete," and can follow one
severity term across all pages.

### P1 — Avoid disruptive automatic page refreshes

**Observed.** A running check reloads the whole document every three seconds
using `meta http-equiv="refresh"` (`check.html.j2:3`). Progress and newly
reported lines appear after those reloads (`check.html.j2:8-24`).

**Why it matters.** Full reloads can reset reading position and keyboard focus,
interrupt screen-reader speech, and make a growing log difficult to read. A
`role="status"` element on a newly loaded document does not guarantee a useful
announcement of only the changed content.

**Recommendation.**

- Prefer a user-controlled Refresh action with last-updated time if the
  no-JavaScript constraint is absolute.
- If automatic updates are necessary, design an opt-in or otherwise adjustable
  update mechanism that preserves focus and scroll position and announces a
  concise state change rather than the whole page. Any change to the no-script
  or content-security-policy decision belongs to the maintainer.
- Show a persistent run summary—state, elapsed time, servers completed, and
  latest meaningful action—above the detailed output.
- Make Stop visually distinct from the primary progress action and explain that
  collected evidence is retained.

**Acceptance check.** A keyboard and screen-reader user can read the current
output, move away and return, and stop the run without focus or reading position
changing unexpectedly.

### P1 — Complete the keyboard, error, and screen-reader flow

**Observed.** The shared header leads directly into navigation and has no skip
link to the main content (`base.html.j2:19-49`). Form errors are generally
rendered as alerts above a form, but controls do not carry `aria-invalid` or
explicit associations to their errors. Help text is nested inside labels, which
can make the accessible name long rather than exposing a concise label plus a
description (`parts.html.j2:29-61`).

Eight sign-in, setup, invitation, two-factor, recovery-code, and problem pages
also inherit only the product name as their document title rather than their
visible page name (`base.html.j2:8`). On Sign-in security, "New recovery codes"
and "Moving to a new phone" use the same heading rank as their parent
"Two-factor sign-in" section (`two_factor_manage.html.j2:23-41`).

**Why it matters.** Repeating the full navigation on every page is costly for
keyboard users. After a failed submission, users should not have to infer which
field needs correction or search for the relevant error.

**Recommendation.**

- Make "Skip to main content" the first focusable element and target a
  focusable `main` landmark.
- On validation failure, provide an error summary with links to fields, move
  focus appropriately, place a concise error beside each affected field, and
  connect hints/errors with `aria-describedby` and `aria-invalid`.
- Keep visible labels short; expose explanatory text as descriptions rather
  than as part of every control's accessible name.
- Test that success messages and status changes are actually announced after a
  POST/redirect flow, rather than relying only on their presence in the HTML.
- Give every page a specific document title, such as "Sign in: Compromise
  Checker", including the dynamic problem title where appropriate.
- Nest the recovery-code and new-phone headings beneath Two-factor sign-in so
  the heading outline reflects the content.

**Acceptance check.** A keyboard-only user can bypass navigation, complete each
form, locate every validation error, and return to the corrected field without
losing entered values. Browser tabs, history, headings, and screen-reader page
announcements distinguish each destination.

### P2 — Reconcile fleet totals and simplify filtering

**Observed.** The screenshot says "1 of your 6 servers needs attention now"
and "All 7" at the same time. The difference is the no-longer-checked server:
the headline excludes removed servers, while the total and counts include them
(`wording.py:368-396`, `fleet.html.j2:23-27,45-55`). This is defensible logic,
but the UI does not explain the two denominators.

**Why it matters.** A security overview should not require users to reconcile
its arithmetic. Removed servers also interrupt the current-fleet triage list.

**Recommendation.**

- Prefer a default list of current servers with a separate, clearly labelled
  "No longer checked (1)" archive filter.
- Otherwise state "6 current servers, plus 1 no longer checked" and make the
  All filter use the same explicit wording.
- Keep one filtering model. The summary counts and filter pills currently repeat
  the same destinations; either combine them or give them clearly different
  jobs.
- As fleets grow, add search by server/group and a small number of useful sorts
  such as urgency and least recently checked. Preserve worry-first as the
  default.

### P2 — Make Known threats action-first

**Observed.** Each threat repeats several full-width server-state groups,
including no sign of exposure and no longer checked, before long remediation
lists (`threats.html.j2:16-38`). In the screenshot, similar pastel groups and
nested bullets make open exposure, uncertainty, history, and reassurance look
nearly equal in weight.

**Why it matters.** The page is dense before the reader reaches what to do. It
also mixes vulnerability exposure with signs of compromise, a distinction new
users may miss.

**Recommendation.**

- Lead each threat with "Action needed" and "Cannot yet judge" states. Keep
  clear, removed, and historical states in collapsed sections with counts.
- Add a page-level summary and filter for servers currently open to any threat.
  Never use this to hide uncertainty; uncertain states remain near the top.
- Use a compact server/status matrix or rows for comparison, with full details
  available on demand.
- Label the page or introduction explicitly as threat exposure and coverage,
  separate from evidence of a break-in.
- Break remediation into short numbered actions, with prerequisites and
  evidence-preservation warnings before destructive or disruptive steps.
- Replace raw reference URLs as visible link text with meaningful titles and
  source domains where available.

### P2 — Improve evidence readability without changing the evidence

**Observed.** Evidence is presented in monospace boxes with
`overflow-wrap: anywhere` (`style.css:447-457`). This prevents overflow but can
split timestamps, paths, hashes, and commands at arbitrary points. Important
metadata and evidence text are often 13–14px.

**Why it matters.** Arbitrary wrapping makes exact values harder to compare and
copy, especially for investigators. Dense raw text also obscures which part of
an excerpt supports the finding.

**Recommendation.**

- Preserve the exact raw text and offer readable line wrapping deliberately;
  long logs may be easier to inspect in a horizontally scrollable, keyboard-
  accessible region with a wrap option.
- Use at least the normal body size for sustained evidence reading, with clear
  line numbers or excerpt labels where useful.
- Put source, event time, and finding number in a consistent compact header.
- Add a finding index and direct permalinks, as recommended above.
- Keep the existing hostile-server-text boundary and masked-content
  explanation; those are strong trust cues.

### P2 — Clarify high-risk forms and destructive actions

**Observed.**

- The shared reauthentication password field uses `autocomplete="new-password"`
  even though the user must enter the existing password (`parts.html.j2:25-28`).
- Several destructive actions use the same green primary style as ordinary
  actions even though a danger style exists: Remove server, Remove person, and
  Delete permanently (`manage_server.html.j2:66-73`,
  `manage_person.html.j2:28-35`, `manage_purge.html.j2:53-62`).
- Server setup always shows fields that apply only to particular authentication
  choices (`parts.html.j2:29-61`).
- Important warnings, actual errors, and routine notices often share the same
  red treatment.

**Recommendation.**

- Use `current-password` for reauthentication so password managers assist rather
  than offering to generate a replacement.
- Reserve the danger treatment for destructive actions, with clear object names
  and consequences. Keep preview-before-delete and typed confirmation; they are
  good safeguards.
- Group server fields into "Connection", "Authentication", and "Administrator
  access". Show conditionally relevant fields through native disclosures or a
  short step flow while retaining a no-script path.
- Distinguish error, warning, and informational notice styles with text and
  icons, not color alone. Reserve assertive alerts for conditions that need
  immediate attention.
- Mark optional fields explicitly where most fields are required.

### P2 — Put contextual help inside the product

**Observed.** The web UI is intended for people who will not use a command line,
but some setup failures direct the reader to `docs/scanner-account.md` as inline
code rather than a usable link (`manage_prepare.html.j2:8-15`). There is no
persistent Help destination in the shared navigation.

**Recommendation.**

- Add contextual links to rendered, version-matched help for scanner account
  setup, host-key confirmation, scoring, evidence retention, and recovery.
- Keep help next to the task and provide a single Help page that collects these
  topics; it need not add another top-level navigation item.
- For first setup, retain the useful stepper but shorten each step to "What you
  need", "What to do", and "What happens next", moving deeper explanation into
  disclosures.
- Do not make successful completion depend on having a source checkout or
  reading repository files.

### P3 — Polish tables, list semantics, small text, and touch targets

**Observed.**

- Checks and Activity tables omit explicit column scopes, and most tables use
  data cells rather than row headers for their primary identifier
  (`checks.html.j2:14-22`, `activity.html.j2:14-22`).
- The threat-rule table has an empty action header and repeated "Change" links
  (`manage_threats.html.j2:78-89`).
- Horizontally scrollable table wrappers are not explicitly labelled or
  focusable (`style.css:500-505`). Actual keyboard behavior needs browser
  testing.
- Counts, excerpts, and timelines remove list styling without the explicit
  `role="list"` used elsewhere; Safari/VoiceOver list behavior should be checked
  (`style.css:273,473,476`, `evidence.html.j2:25,53`).
- Several metadata labels are 12–13px, and native `summary` controls have a
  relatively small text-only target (`style.css:273-278,328-342,461-462`).
- Recovery codes always use two columns; real code lengths need testing at
  narrow widths and with enlarged text (`style.css:533`).

**Recommendation.**

- Add table captions or accessible names, explicit column scopes, and row
  headers for the server, person, or run identifier.
- Name the action column and give repeated links contextual accessible names,
  such as "Change threat updates for shop-web-1".
- Ensure scroll regions are keyboard operable and labelled; test at 320px and
  400% zoom. Data tables may scroll, but users must be able to reach and read
  every column. Check that overflow containers do not clip focus outlines.
- Preserve count, excerpt, and timeline list semantics consistently where the
  target browser and screen-reader combination removes them.
- Increase important metadata toward 14–16px and give disclosures and compact
  filter controls more generous touch areas, ideally near 44px on touch layouts.
  This is a readability and motor-accessibility improvement, not a claim that
  every current target fails WCAG's spacing exception.
- Let recovery codes collapse to one column when their content or available
  width requires it, without truncating or wrapping codes ambiguously.

## Suggested delivery order

### Quick, low-risk improvements

1. Add the skip link and main target.
2. Give every page a specific document title and correct the two-factor heading
   levels.
3. Correct reauthentication autocomplete.
4. Apply consistent danger styling and contextual accessible link names.
5. Add table names/scopes and test keyboard access to horizontal scrollers.
6. Clarify current-versus-removed totals in wording.
7. Add a visible mobile-navigation overflow cue if a larger navigation change
   must wait.

### Focused design work

1. Prototype the compact phone fleet and test it against the demo incident.
2. Prototype grouped findings plus a finding/evidence index using the existing
   51-finding case; compare time-to-first-action with the current page.
3. Redesign the estimate block and stable severity vocabulary together so the
   fleet, server, evidence, and reports remain consistent.
4. Redesign check progress around readable, non-disruptive status updates.
5. Simplify Known threats and high-risk forms using the same progressive
   disclosure patterns.

## Validation plan

Before considering the design work complete:

- **Keyboard:** complete sign-in and two-factor setup, add and confirm a server,
  start/stop a check, inspect a finding and its evidence, accept a baseline, and
  preview deletion. Confirm visible focus and no unexpected focus resets.
- **Screen readers:** test at least NVDA with Firefox and VoiceOver with Safari.
  Check navigation, headings, tables, disclosures, errors, status announcements,
  finding severity, and evidence source labels.
- **Reflow and input:** test 320px width, 200% and 400% zoom, long server/group
  names, long unbroken evidence, touch input, and both themes. Include forced-
  colors/high-contrast mode where available.
- **Automated accessibility:** run a tool such as axe on representative states
  of every template, including validation errors and long results. Treat it as
  a supplement to, not a replacement for, manual testing.
- **Usability:** with a small mix of security specialists and the non-specialist
  administrators the product targets, ask users to find the server needing
  action, explain how reliable its estimate is, locate the evidence for F-23,
  identify servers currently open to a threat, and recover from a form error.
  Record wrong turns and time to completion rather than asking only whether the
  UI looks clear.
- **Regression checks:** retain the current contrast strengths, no-script task
  completion, hostile-text escaping, and the rule that incomplete coverage never
  reads as a clean result.

## Product decisions to settle before implementation

These are design and wording decisions for the maintainer, not assumptions made
by this review:

- Whether removed servers leave the default fleet list or receive explicit
  separate labelling. Recommendation: separate them from current triage.
- Whether the numeric probability remains prominent or becomes secondary to the
  stable band. Recommendation: retain it, but subordinate and explain it.
- Whether automatic check progress may use an optional scripted enhancement.
  Recommendation: preserve a complete no-script path and avoid whole-page
  reloads either way.
- Which finding relationships are safe and useful to group visually.
  Recommendation: use existing correlations and repeated finding types, while
  leaving every individual finding and excerpt reachable.
