# Polishing the web interface (2026-12-12)

Draft 2. Built from the design review of 2026-12-10 (`docs/ui-design-review-2026-12-10.md`).
All eight decisions at the end were settled by John on 2026-12-12, one at a time; the designs
he approved are on the canvas "Estimate block: today vs proposed" (Claude design artifact
JDf2qfwDHYpx12Utknt6PG).

## The problem

The interface reads well when a fleet is small and clean. It is weakest at the moment it matters
most: a compromised server. The demo's worst server shows 51 findings as 51 cards of equal weight,
the phone view shows no server at all in its first screen, part of the top bar is hidden in a
scroller with no cue, and a running check reloads the whole page every three seconds. Smaller
gaps sit underneath: no skip link, sign-in pages titled only with the product name, form errors
not tied to their fields, destructive buttons in the same green as ordinary ones.

I checked the review's main claims against the templates on 2026-12-12 and they hold:
`check.html.j2:3` has the three-second refresh, `base.html.j2` has no skip link, eight page templates
set no title of their own, `parts.html.j2:26` asks for `new-password` when confirming the
current one, and Remove server, Remove person and Delete permanently use a plain `<button>` while
a `.danger` style exists (`style.css:223`).

## What changes

- **Triage first.** The phone's first screen shows the most urgent server. A server with many
  findings opens with a short overview (F-number, title, severity, new or not) that links to each
  finding and its evidence. Related findings are grouped, and every one stays reachable.
- **One answer for the estimate.** The band's words lead; the percentage follows as a labelled
  model estimate, beside when it was checked and how complete the check was. A low number from a
  stale or partial check never looks like a clean result.
- **One word per band.** The same name for a server's band on the fleet page, its filters, its
  own page and the reports.
- **A calmer running check.** No more full reloads every three seconds without a way to stop
  them. A short run summary sits above the output.
- **The accessibility basics finished.** Skip link, page titles, heading order, form errors tied
  to their fields, table headers, named scroll regions, danger styling on destructive actions.
- **Help inside the product** for the tasks a non-specialist gets stuck on, instead of a path to
  a file in the repository.

## What stays

- **No script.** The content security policy (`default-src 'none'`, `middleware.py:17`) is
  unchanged. Every step below works with links, forms, `details` and CSS.
- **Scores, bands and checks don't change.** This is presentation and wording. The golden
  reports pin findings and scores in JSON, so they don't move; the HTML and PDF reports gain the
  band phrase beside the band name (decision 3), with their tests.
- **The look of 2026-11-03** (`plans/look-build-plan-2026-11-03.md`): the palette, colour meaning
  only worry, the contrast the review measured. New tints are checked against AA in both themes.
- **Trust cues stay:** the hostile-text boundary on evidence, the masked-content note, and the
  rule that missing coverage never reads as clean.

## Steps

Each is one PR into dev, with an agent review and then Copilot, and tests in `tests/test_web*.py`
for what the pages render. Screenshots for the PR come from the saved five-day demo run
(`tests/integration/screenshots.py --dataset ~/demo-saves/run-a9020b-backup`), at 390 px and at
desktop width in both themes, so no Linode is needed.

### Quick fixes (no decisions needed)

- **U.1 Page structure.** "Skip to main content" as the first focusable item, with `main` as its
  target. A specific title on every page, the problem page's own title included. The two
  sub-headings on Sign-in security nested under Two-factor sign-in. Tables get captions, column
  scopes and row headers for the server, person or run; the threat-rule table's action column
  gets a name and its "Change" links say what they change. Scroll wrappers become labelled,
  focusable regions. Counts, excerpts and timelines keep list semantics (`role="list"`).
  Recovery codes drop to one column when narrow. Small metadata (12–13 px) moves up to 14 px.
- **U.2 Forms**, split in two (John, 2026-12-12), since the field-level errors change how each
  form reports its problems:
  - **U.2a Forms and notices.** Danger style on Remove server, Remove person and Delete
    permanently, with the object named in the button. Hints become descriptions
    (`aria-describedby`) instead of part of the label; as built, each hint sits after its label, so
    it is also read in place.
    Three notice styles, error, warning and information, told apart by their mark and words as
    well as colour; `role="alert"` only for errors. Optional fields marked. As built: the
    review's `current-password` for reconfirming is used only when a two-factor code is asked
    for too (John, 2026-12-12). Without two-factor it stays `new-password`, as the security
    review of 2026-10-31 (5.10) chose, so a password manager doesn't fill the confirmation in
    for whoever is at a browser left open.
  - **U.2b Field-level errors.** On a failed submit: an error summary at the top linking to each
    field, the error beside the field, `aria-invalid` on it, entered values kept. Each form's
    problems carry the field they belong to, with a test per form. In three pull requests (John,
    2026-12-12):
    - **U.2b-1:** the shared pieces (`checker/web/problems.py`, the `problem_list` and field
      macros in `parts.html.j2`) and the two server forms, Add a server and a server's settings.
      A wrong password or code to confirm brings back the same form, with what was typed, the
      error beside the password box and a 403. With two-factor on, it still doesn't say which of
      the two was wrong. Focus goes to the list as the page opens through `autofocus`, since
      pages carry no script.
    - **U.2b-2:** the other Manage forms (settings, first setup, daily check, purge, people, threat
      updates, updates, whitelist rules, the evidence key, preparing a server, a server's host key).
      Settings show every field's problem at once, not the first. On a page with several forms (a
      person's page, a server's, threat updates, deciding about a server), each form's boxes carry
      their own prefix (`remove_`, `key_`, `retire_<update>_`, `approve_<digest>_`) so ids stay
      unique, and its problems are listed above it. A form that has gone from the page by the time
      it comes back, such as a rule that changed, has its problems listed at the top with no links.
      A wrong password on confirming a server's key doesn't contact the server to show the form
      again: it's listed above the button that asks for the key.
    - **U.2b-3:** the sign-in forms (sign in, two-factor code, setting up two-factor, the first
      account, an invitation, changing a password). A refused sign-in lists one problem linked to
      neither box, so it still can't say which usernames exist, and nothing typed comes back, since
      a password typed in the wrong box would be in the page. Sign-in security's three confirming
      forms carry their own prefixes (`codes_`, `off_`). First, a fix to U.2b-2 (John, 2026-12-12):
      a baseline or rule whose effect changed since the page opened, after a wrong password or a
      "look again" refusal, isn't offered again from that page; it says so and links to the page
      opened again, since approving a rule hides findings from then on. When a rule's form was sent
      from a page whose file has changed since (another rule in it decided, or the file edited),
      every rule from that file is withheld the same way.

### Design work (each waits on its decision)

- **U.3 Phone fleet and the top bar** (decisions 1 and 6). Compact phone summary: headline, the
  one action, a single row of counts. The estimate caveat moves into a `details`. The lighthouse
  hides below a set width. Counts and filter pills stop repeating each other. On a phone the top
  bar is one row: Servers, Checks and a "More" menu (decision 6). Removed servers in their own
  filter (decision 1).
  **The alert strip** (John, 2026-12-12; drawn on the canvas's "Alert strip" boards, one-line
  version approved): while a server is at "Strong signs of a break-in" or "Signs of a break-in"
  (not "Some warning signs", John, 2026-12-12, so the strip isn't learned to be ignored), every page but Servers and that server's own page shows a red strip
  under the top bar, on phones and computers alike. One line ("**shop-web-1**: Strong signs of
  a break-in" and a chevron), at least 44 px tall, the whole strip one link to the server's
  "What happened, in order"; never more than two lines (John), so a long server name is cut
  short with the full name in the link's accessible name. For several servers it is one line,
  "**2 servers** need attention now", linking to Servers filtered to them, coloured by the most
  serious band among them. Server-rendered, no script.
  Split into three PRs (John, 2026-12-12): **U.3-1** the top bar; **U.3-2** the Servers page (phone
  summary, the caveat's `details`, the lighthouse, counts and filters, the "No longer checked"
  filter); **U.3-3** the alert strip, last because it sits under the bar U.3-1 changes. **U.3-1 as
  built:** on a phone the bar is the brand row (coil, name, theme, Sign out) over one row of
  Servers, Checks and a "More" `details` holding Known threats, Manage (full access only), Activity
  and Sign-in security. "More" is highlighted, and says so to screen readers, when the page is under
  it; Servers stays in the bar on every page. The links past Checks are drawn twice, once for each
  width, with the set not shown hidden from screen readers too. Below 24rem the product name is kept
  for screen readers only, so Sign out stays on the brand row.
  **U.3-2 as built:** servers no longer checked leave the default list for a "No longer checked (N)"
  filter, so the headline, "All" and the list count the same servers. Only one whose last result was
  Low with nothing worrying goes there (its only doubts are ones it earns by no longer being
  checked: collected long ago, threat packs or settings changed since), or one never checked or
  whose results were deleted; any other removed server stays in the list with its result (reviews of
  #379). The counts in the band are the only filter by result (John, 2026-12-12): the buttons under
  "Your servers" keep All, the groups and "No longer checked", and the list's heading names the
  result it's narrowed to. On a phone the counts are one wrapping row of small links, the caveat is
  a `details` line ("This is an estimate, not proof"), the band has one action ("Add a server" is
  under More, in Manage), and the lighthouse goes below 40rem. With large text on a narrow phone, a
  row's result and estimate take its whole width, so nothing runs off a 320px screen with text
  doubled.
  **U.3-3 as built:** the strip is an `aside` ("Needs attention now") between the bar and the page,
  on every page but Servers, for fully signed-in people. It counts the servers the Servers headline
  calls "need attention now" (tones critical and high: break-in signs, or a result that can't be
  read; a removed one with such a result included). One server: its name and its own verdict,
  linking to its page, which U.5b opens on "What happened, in order"; not shown on that server's own
  pages (its page, its evidence, deciding about it, a decide form shown again). A long name is cut
  short on a line of its own, so the verdict after it is always seen; the page holds the name whole.
  Several: "N servers need attention now", linking to Servers filtered to them (`?show=attention`);
  the names are on that page, not read out on every other. Working it out reads every server's
  latest result (about 250 ms for 7 servers), so the answer is kept for 30 seconds per process, one
  read at a time, and forgotten after anything done from these pages or when a check they started
  finishes (a read begun before that isn't kept); a scheduled check shows within the 30 seconds; the
  Servers page is always fresh. If the results can't be read at all, the strip says so and links to
  Servers (no answer is not "all clear"); that is kept too, so a store out of reach doesn't hold up
  every page. Dark theme: a tint with the colour drawn on it, as the badges are.
  John, 2026-12-12: with text enlarged to 200% on a narrow phone, the verdict may wrap onto a third
  line rather than be cut short; the name is still the part that gets cut. **U.4 split in two** (as
  U.3 was): U.4-1 the estimate panel and the old and partial flags; U.4-2 the band words everywhere
  (decision 3). **U.4-1 as built:** on a server's page the band's words are larger and lead; the
  number moves into a "Model estimate" panel (an `h2`): the percentage, the band scale without its
  words, the checked time (": may be out of date" in amber when old; "When it was checked isn't
  known" in amber when the time is missing or ahead of now), the coverage, and a "What this estimate
  means" `details` until U.9's page (only with an estimate). The checked time leaves the line under
  the name when the panel shows it. A partial check is the tool's own judgment: a collection that
  didn't complete, or part of what it reads that couldn't be read (the doubts "this collection was
  …" and "part of this server …"). It gets a bold line under the verdict, "Part of this server
  couldn't be checked.", on the page and on each Servers row, and "Partial check: N things couldn't
  be checked" in amber in the panel; the notes that said it go. Routine gaps (a log cut short, no
  list of boots) stay a quiet note, said once on the server's page, in the panel. An old check gets
  "This server hasn't been checked recently." under the verdict, and leaves the notes. A Servers
  row's number sits under a "Model estimate" label. Amber text sits only on the white panel: on the
  band's green it is 3.8:1, so the lines under the verdict are ink.
  **U.4-2 as built:** the four phrases live once, as `BAND_PHRASES` in `checker/scoring.py`, beside
  the bands' thresholds; the verdicts, the counts and the Servers filter heading use them
  unshortened, the same for one server or ten (only "Needs a closer look" changes with the count).
  The decide page says a band by its words ("from 67% (Signs of a break-in) to 12% (Some warning
  signs)"), and the README's table matches. The HTML report's score line prints "Elevated: some
  warning signs"; its summary table keeps the short band in the pill with the phrase under it (the
  PDF's columns stay readable), and its finding-count columns are headed "Findings, each by its own
  rating". The command line keeps the bare band, which scripts and the demo tooling read. Above the
  findings, on a server's page and its evidence page, one line says each finding has its own rating,
  from Very serious down to For information, and that the verdict is worked out separately, mostly
  from the possible signs of a break-in. The findings section that was "Signs of a break-in", the
  High band's name, is now "Possible signs of a break-in" (John, 2026-12-12). The notify summary
  follows in U.3b.
- **U.3b Notifications link to the server** (John, 2026-12-12). When the web interface's
  address is set, each line of the notify command's summary carries a link to that server's
  page, which opens on "What happened, in order", since an admin away from work reads the
  notice on a phone and can't open the report path it gives today. Its band words follow
  decision 3. Its own PR, with `docs/scheduling.md` updated.
- **U.4 The estimate and the band words** (decisions 2 and 3). The estimate block on the fleet
  row and the server's headline: band words first, "Model estimate: 16%"
  second, checked time and a coverage state ("2 coverage gaps", "Partial check") beside it, and
  a link to what the estimate means (U.9 supplies the page; until then, a short `details`). The
  band names made consistent across `wording.py` and `finding_words.py`.
- **U.5 Findings and evidence, one view** (decision 5; the merge is John's, 2026-12-12). The
  server page's finding cards and the evidence page become one deep-dive view. An overview list
  at its top, with stable `#F-23` anchors. Findings from the same check and variant share one
  card, as drawn on the canvas: a row per finding with its F-number and summary, opening to its
  full excerpts (each with its source and time) and a "See it in order" link to its step in
  U.5b; a finding in a chain carries a "Linked with" line. Server-side filters (severity, new,
  section) as query strings once a server has more than about 15 findings; "Hidden as accepted"
  and "Couldn't be checked" stay in this view. The evidence page's minute-level timeline goes,
  since U.5b replaces it, and its address redirects to the new view so old links keep working.
  Opening it stays an evidence view in the activity record. The AI advisor's explanation stays
  on the default view, under the sequence.
  **U.5 split** (like U.3 and U.4): U.5-1 groups the server page's finding cards; U.5-2 merges the
  evidence page into the server page (excerpts in each row, the redirect); U.5-3 adds the overview
  list and the filters. The evidence page's timeline stays until U.5b replaces it, so no build is
  without one. **U.5-1 as built:** findings share one card when they have the same check, variant,
  rating, words (the title can change them), known-threat line and ATT&CK techniques: its
  explanation, known-threat line and advice once, then a row per finding (`details`, the first open)
  with its F-number, title, what the server said and a "See the evidence for F-n" link (U.5-2 put
  the excerpts there in its place). Anything else keeps a card of its own, so a card never states
  something one of its rows wouldn't; a card with one finding looks as before, with its evidence
  link and any chain line added. Each finding with a card has a stable `id="F-n"` on the server page
  and on the evidence page; in a grouped card it sits inside the row, so following a link opens a
  closed row (Chrome 97+, Firefox 139+ and recent Safari; an older Safari leaves the page where it
  is, since there's no script to open the row, and each card's first row is open). A finding in a
  chain says "Linked with F-n: what the chain found", linking only to findings that have a card;
  when none of its chain's other steps has one (a login seen only in the logs, or a finding hidden
  as accepted), it says "Part of a pattern: what the chain found". **U.5-2 as built:** until U.5b
  makes the steps in order the default view, the merged view is the server page itself. Opening it
  reads the server's stored events as the evidence page did, and the activity record says "viewed a
  server's evidence" ("viewed a server's results" when the evidence can't be shown). Each row shows
  the excerpts its finding rests on, each with its source and time, in place of a link. Below the
  findings and the AI advisor's words come the evidence page's order of events (folded behind "Show
  the N events", since a busy server's runs to dozens, until U.5b replaces it), the hidden findings
  with the rule hiding each, what the check couldn't see, and the collection's fingerprints and
  record of custody. The evidence page's warning that the results describe weaknesses, and that
  secrets were masked, joins the server notes. `/hosts/NAME/evidence` redirects to `/hosts/NAME`,
  and the browser keeps an `#F-n`. Both reads come from the same stored analysis; when they don't
  match (a check landed between them) or the evidence can't be read or shown, the page shows its
  findings and says what is missing, suggesting a reload only for the first. A finding that cites no
  evidence (a state, a count) isn't said to be missing any. Cost on the five-day demo save, re-
  scored on a copy: the busiest server (shop-web-1, 74 findings, 6,917 events) opens in about 240
  ms, about 110 ms more than without its evidence, once the logs' names are worked out once per page
  instead of once per finding (858 ms before that); its page is 113 KiB. The docs' evidence
  screenshot is gone; U.10 retakes them all. The evidence of a server whose newest analysis stopped,
  reachable before only by typing the evidence page's address, isn't shown: the server page shows no
  older analysis in that state. Its anchors were `#finding-N` by list position, so an old link's
  fragment lands at the top. **U.5-3 as built:** above the first section, an overview list names
  each finding on the page in the cards' order, with its F-number, rating, title and a New mark,
  each linking to its finding; it shows from four findings up (`OVERVIEW_FROM`), since below that
  the cards are the overview. It is split under each section's name when there's more than one, and
  on a server with more than 15 findings and no filter on it is folded behind "All 53 findings, by
  section", so the first card isn't pushed far down; filtered, or with 15 or fewer, it is open
  (John, 2026-12-12). Past 15 findings (`FILTER_ABOVE`) a form above it narrows the page by rating,
  by section and to the new ones: a GET form asking for the same page, with no script. A choice the
  page doesn't offer is ignored; choices that together match nothing say so, with the link to show
  all. While narrowed, the page says "Showing 6 of 53 findings" with a link to show all, each
  section's heading says "(6 of 49)", sections with nothing left and the lists only for information
  step aside, a card shows the rows that passed, and a "Linked with" link to a finding filtered out
  goes to the whole page. At a glance and the line on ratings still count the whole server; hidden
  findings and what couldn't be checked stay below.
- **U.5b What happened, in order** (John, 2026-12-12; drawn on the canvas's "What happened, in
  order" board and approved by John the same day). It is the server page's DEFAULT view, under
  the headline band (John, 2026-12-12); the findings ("Signs of a break-in" and the rest) become
  the deep dive into the evidence, and should make that deep dive as easy as possible. Every
  step links to its finding in the deep dive and every finding links back to its step ("See it
  in order"), by stable anchors; both views carry the same two-way switch at the top. A server
  with no steps tied to findings (a clean one, or only weak spots and exposures) leads with its
  findings instead. Building the sequence reads the server's stored events, as the evidence
  page does today, so opening a server becomes an evidence view in the activity record and
  costs an events load: U.5b measures that on the demo's busiest server.
  Each step to the second (finer where the log gives it), with the gap since the previous step,
  its log source, and a link to its finding; chains labelled. Findings about a state have no
  time of their own (`first_seen`/`last_seen` are null for them, `docs/report-json.md`), so they
  show the two checks they fall between. The page shows the pace and doesn't label an attack as
  a person's or a program's; it keeps the warning that a broken-into server can have false
  logs. Builds on the evidence page's existing "What happened, in order" timeline, which today
  shows times only to the minute (`wording.when`).
  **U.5b split** (2026-12-12), as U.5 was: U.5b-1 the two views, the steps with their times and
  gaps, and the links both ways; U.5b-2 the chains labelled and the findings about a state placed
  between their two checks. **U.5b-1 as built:** the server's address (`/hosts/<name>`) leads with
  the steps when at least one is tied to a finding with a card, and with the findings otherwise; the
  findings and evidence are always at `/hosts/<name>/findings`, the steps at
  `/hosts/<name>/in-order` for a server that leads with its findings (so its "For information" steps
  and its known threats' dates are a switch away), and the old evidence address goes to the
  findings. A filtered link from before (`?severity=` and the rest) goes to the findings with its
  query. The switch is a pair of links with `aria-current`, shown when there is anything in order,
  with counts ("64 steps", "70 findings"). A step is one logged event behind a finding, with a zone
  on its time (corrected for the server's clock); its anchor `E-<n>` is the event's place in that
  check's parse, and lines in the same second keep the log's order. Steps are grouped by the day
  (UTC) their shown time falls on, never going back to a day already passed. A time is to the
  second, or to the millisecond when the log line itself was finer: the clock correction is measured
  to the microsecond, so a whole-second line's corrected time is shown rounded back, while the order
  follows the unrounded times so rounding never reverses it (a stored time keeps no trailing zeros,
  so a finer line logged at .000 counts as whole). The gap is said as a person would ("400 ms
  later", "3.1 s later", "12 min 9 s later", "2 days 1 h later"), in whole seconds ("In the same
  second", "3 s later") when either line was logged to the second, counted from the seconds the two
  clocks show and never below nothing. The threat packs' windows sit among the steps as marks with
  their own time, and odd stored windows lose only themselves. A time a step can't hold loses only
  that step. Which view leads is decided before any cut. Past 300 steps both ends are kept and the
  gap after the cut is left out. The events behind "For information" findings are steps too, named
  by their rating and title with no link or number, since those findings have no card (John,
  2026-12-12: on the demo's busiest server, 4 of 64 steps, all account changes from the logs). Each
  carded finding drawn from the logs links "See F-n in order" to its first step. The steps view also
  shows how far back the logs go, since the first step may only be where they begin. The AI
  advisor's words go under whichever view leads. Only on the findings view: the hidden findings, the
  rest of "What the check couldn't see", the "No warnings" caveat, the known-threats link, and the
  fingerprints and record of custody. Cost, measured on the demo's busiest server (74 findings,
  6,917 events, 64 steps) on a scratch copy of the five-day save: both views load in about 0.5 s, as
  both read the events; a server with nothing in order, about 0.37 s. **U.5b-2 as built:** a finding
  with no step of its own that rests on a change (`evidence` with `change`) goes in as one "Some
  time between …" item per pair of checks, taken from the stored `span` (the controller's own
  times): the last check and this one when the finding is marked `since_previous`, the baseline's
  and this one otherwise, or when there was no last check or the last was the baseline (one item,
  never two for the same window). One marked `uncertain` (its comparison may be wrong) gets no
  window, as the whitelist's span leaves it out, and is seen at this check. It sits at the earlier
  check, so the order stays true, and doesn't count as a step or break the gaps. Every other finding
  with no step (a state seen only now, such as a program running, a weak setting, or an `uncertain`
  change, or a change whose window is empty) goes in one last item, "Seen at this check, on …, with
  no earlier time known:", last of all, after anything logged while the check ran (its time is when
  it started), under a heading of its own, "At this check", since the check can run past midnight
  (John, 2026-12-12, over the first build, which left them out: on the demo's busiest server 18 of
  its 53 rated findings, 14 of them possible signs of a break-in such as a reverse shell, were in no
  item). So every finding is somewhere in the order, except one resting on log lines that can't be
  placed (no usable time, or from an older version), which the page's note covers, and one whose
  steps fall in a long list's cut. "For information" findings fill these items too, unlinked, so any
  server with a stored span and a finding in effect offers the in-order view. It folds and links the
  same way, with the anchor `seen-now`. Its anchors are `since-previous` and `since-baseline`, and
  each finding's line has its own (`since-baseline-F-n`, highlighted when landed on), which is where
  "See F-n in order" lands. Past 5 findings the list folds behind its sentence and a count (John,
  2026-12-12: on the demo's busiest server the baseline item held 28, all before the attack's
  steps); a link to a line inside asks for that list open (`?open=since-baseline`), so every browser
  shows it. The steps view says, when there are such items, that a change found by comparing has no
  logged time and is shown at the earlier check, with the times this tool made the checks, and that
  what this check saw with no time of its own is at the end. A step whose finding is in a chain
  carries the findings view's "Part of a pattern: …" line, once per pattern title (an untitled one
  only when there's no titled one); in a between item each finding carries its own, under its line,
  since the findings there are unrelated. Which view leads still turns on timed steps only. The demo
  saves have no chains, so patterns rest on the tests.
- **U.6 Evidence readability.** A compact header on each excerpt: source, event time, finding
  number. Evidence text at body size. Long lines scroll inside a focusable region by default,
  with a link that switches to wrapped lines (a query string, remembered for the page); wrapping
  breaks at spaces and slashes before it breaks anywhere. The raw text itself is untouched.
  **U.6 as built:** each excerpt's header gives its source, its time to the second ("18 Nov 2026,
  04:15:09 UTC", the report's corrected time; "(server's clock)" for a time it couldn't correct) and
  its F-number. An evidence line, in the findings view's excerpts and the steps view alike, is a
  `<pre>` at body size (1rem) on one row that scrolls sideways (runs of spaces collapse, as they did
  before; a line break was already shown as `\u000a`). A shade at an edge shows there's more to
  scroll to (a `local`/`scroll` background pair, no script), and the line can be focused
  (`tabindex="0"`, `role="group"` with a label) so a keyboard can scroll it. In the steps' grid the
  body may shrink (`min-width: 0`), or a long line would widen the page (review). "Wrap long lines"
  adds `?wrap=1`, and every link on the page keeps it (`wrapping`, joined to any `?open=` before the
  fragment): the filters, "Show all", the view switch, "See F-n in order", the steps' finding links
  and "Linked with". Wrapped, a line breaks at spaces and at the `<wbr>` put after each slash, and
  anywhere only when it must; it isn't a tab stop then, having nothing to scroll. The `<wbr>` goes
  in only when wrapping, since browsers break at one even in a line that doesn't wrap, and the text
  is escaped before it, so the page's text is unchanged. The switch, with a sentence saying
  what it does ("A long line of evidence scrolls sideways." / "Long lines of evidence are wrapped."
  with "Show each on one line"), shows above the filters when a finding has excerpts, and just above
  the steps.
- **U.7 A running check** (decision 4). A run summary above the output: state, elapsed time,
  servers done, last meaningful step. Updates every 30 seconds by default, each person's
  own rate kept with their account, and a Refresh button. Stop gets the danger style and a line
  saying collected evidence is kept.
  **U.7 as built:** a check run from a page prints a progress line at each stage, each starting
  "Progress: " (`checker.schedule.PROGRESS`): "Collecting from N servers." ("from k of N" when some
  are left out for wanting a password), "Collected from X (k of N)." or "Couldn't collect from X (k
  of N).", "Working out the results for X.", "Done with X (k of N)." (however its turn ended) and
  "Writing the report." (John, 2026-12-13, over a separate progress file). Progress is best-effort:
  if a line can't be printed the run carries on without it (review). The page reads only those exact
  sentences about the run's own servers (`runs.progress_of`), so other output can't pass for
  progress; the lines also show under "What it reported". The summary above the output: state, time
  so far (or "Took"), servers done (only with more than one server, since one is done only when the
  check is) and the last step (not once finished, when it would read as still going). An analysis or
  AI advice prints no progress, so it shows state and time, and its Stop has no line about what's
  collected. Each person's rate is a `Preferences` row (migration 0007), set by a form any signed-in
  person may use (`check_updates`, like the theme), with "For your account, in any browser." under
  it and a quiet Save. Each update goes to a new address (`?at=`), since the same one with only
  `#latest` would just scroll, and lands at the newest output line (the summary, before there is
  any); `?busy=1` is kept, so someone whose check didn't start keeps reading why. Refresh is a GET
  form for the same reason, with the update time beside it, in UTC. Stop has the danger style and,
  on a check, "Stopping keeps what it has collected so far."
  Copilot's review: the newest 50 progress lines are kept apart from the rolling output, so a big
  run's summary outlasts it; state, running and end are read together (`runs.snapshot`); a run ended
  by a restart shows no "Took", its end having been written down only at the next start; a server
  whose bundle couldn't even be created still gets its "Couldn't collect" line, once the collection
  ends; a long last step wraps; and the rate form is on the Checks page too, which never reloads, so
  a keyboard or screen reader can make the choice without a reload cutting it short. Not taken: a
  typed password that is also a server's name or a word of a sentence is masked in a progress line
  too, so the summary stops updating; the masking stays, since it matters more.
- **U.8 Known threats.** The page says at the top that it shows exposure to known threats, which
  is separate from signs of a break-in. A summary of servers open to any threat, with a filter.
  Each threat leads with "Action needed" and "Can't judge yet"; clear, removed and past states go
  into `details` with counts. Remediation steps render as a numbered list, with evidence-keeping
  warnings first. Reference links show a title or the site's name instead of the raw URL. Packs
  don't change format; where a pack gives no title, the domain is shown.
  DECIDED (John, 2026-12-13): a link shows the domain plus the last part of its address
  ("github.com: GHSA-w8hw-w9fx-j79w", or a query's `id=`), so several links on one site read
  apart. Servers open while a threat was active and fixed since get their own group in view,
  "Fixed now: check for a break-in", after "Can't judge yet": they're the likeliest to have
  been broken into. Only clear, kept-off and removed servers fold.
- **U.9 Help and server setup** (decision 7). A Help page with short in-product text on scanner
  account setup, confirming a host key, what the estimate means, how long evidence is kept, and
  recovering access; contextual links to it from the pages where each comes up, replacing the
  `docs/scanner-account.md` path in `manage_prepare.html.j2`. The server form grouped into
  Connection, Authentication and Administrator access, with fields for one sign-in method inside
  that method's `details`. First setup's steps trimmed to "What you need", "What to do", "What
  happens next".
  Split in three (John, 2026-12-13): U.9-1 the Help page and its links; U.9-2 the server form;
  U.9-3 first setup. Help is open before signing in and at the code step, since getting back in
  is one of its topics, and holds nothing about any server; signed out, its footer link shows at
  every width, as there's no More menu then.
  **U.9-3 as built:** each step still to do is a list of three parts, "What you need", "What to
  do" (the button, link or form) and "What happens next"; a done step keeps its one line. The
  longer reading goes into a `details` under the step: where the evidence key's file is and what
  losing this machine means, the AI advisor's API key, using a key of your own. Warnings stay in
  sight, and so does the note on what the AI advisor sends, since the field under it points up to
  it. Setting up a server links to Help's two topics on it. A step that's done keeps one line (the
  backup: "Show the key again"; the set-up: each server's link). Each "What you need" names the
  password, and a code when two-factor sign-in is on, wherever the step's form asks for them.

### Checking it

- **U.10 Validation.** An axe run over every template's main states (errors, long results, both
  themes) using the `shots` extra's Playwright, as a script beside `screenshots.py` (axe is
  injected with the policy bypassed in the test browser only). Keyboard runs of the review's
  task list. Screen readers as decision 8 splits them. Fresh README and `docs/web.md` screenshots. The
  review's acceptance checks, each ticked or noted, recorded in this plan's "as built" section.
  Split in two (John, 2026-12-13): U.10-1, the axe scan, first, so what it finds is fixed before
  a demo fleet is paid for; U.10-2, with a fresh fleet, the screen readers, the screenshots and
  the acceptance checks. **U.10-1 as built:** `tests/integration/axe_check.py`, beside
  `screenshots.py` (whose account and sign-in it shares), runs axe-core 4.14.1 (fetched from the
  npm registry and checked against its published digest each run) over every template: signed in,
  light and dark, each `details` opened first; the pages open before signing in, a refused sign-in,
  the code step, an invitation's link and (on a new machine) the first account's; setting up
  two-factor sign-in through to its code to scan and recovery codes; a check's page; "not found"; the evidence key shown; four forms sent back
  with a problem list (Add a server past its confirmation, so its fields are marked); three pages
  at 390 px. Over a saved demo run (`--dataset`) and over a new machine's pages (`--fresh`, no
  servers, first setup with nothing done). Each page has to answer 200 where it was asked, and a
  refused form has to show its problems, or the run stops: the agent review found `/decide` with
  no server scanned as a "not found" page before this. WCAG 2.2 A and AA rules fail the run;
  best-practice ones are listed. The first run found one: the Known threats reference links, one
  to a line, were under the 24 px target size; each now has a taller target. Then 117 page states
  over the five-day demo run and 75 over a new machine, with nothing found.
  **U.10-2's keyboard and reflow part, as built** (no fleet needed):
  `tests/integration/keyboard_check.py`, on the same copies as `axe_check.py` (whose home,
  accounts and server it shares). Every page, signed in, light and dark, every fold opened, tabbed
  through from the top to a marker put at its end (a stop met again before that is a trap). Each
  stop has to show a focus outline of 2 px or more that stands out 3:1 from what's drawn behind it, or a shadow it doesn't have without
  focus (a card's own shadow isn't an indicator). It also has to be seen: a size, in the window, not see-through, not
  cut off by a box around it, and not covered on every line it takes. Focus can't stick (a time
  field's own parts aside), and anything that takes focus but wasn't reached fails. Each page has
  to answer 200 where it was asked. The review's tasks are done by keyboard alone once a page is
  open: signing in with a code; setting up two-factor sign-in through its recovery codes; a
  finding from the overview to its row (opened by the link) and on to its evidence, or its "See
  it in order"; accepting a baseline where a server has a change to accept; previewing a
  deletion. On a new machine only (`--fresh`, the task plan's own test), also adding a server and
  asking it for its key (refused, with focus on the problem), and starting a check and stopping it
  (its record has to say stopped), all against 127.0.0.1: a dataset's servers' addresses aren't
  this run's to use. Each task says ok, partly, skipped or failed; one that lands on a refusal or
  an error page, or anywhere but where it should, fails, and a server error stops the run. Every page, folds open, is
  checked at 320 px (400 % zoom), 640 px (200 %) and 1280 px, on a new machine with a server whose
  name and group are 63 characters with nowhere to break (and that server's own pages). A page
  fails when something reaches past the window on either side, when text runs past it, when a box
  cuts its text off (sideways or below), or when an ordinary word (under 20 characters) is split
  between two letters, anywhere on the page. A region that scrolls
  sideways may hold something wider if it fits itself; text fields' own scrolling is allowed, and so
  is the alert strip's name, cut short on purpose (John, 2026-12-12). The long-named server is
  never checked, so states with a result (the alert strip, findings) are measured with the demo
  run's shorter names only. Not checked: a word split across two elements, an overlay that lets
  clicks through, and a focus ring cut off at its edges but not its middle (the first and last
  overview rows lose part of theirs to the list's rounded corners and stay plainly marked).
  `--shots` adds pictures at each width and in forced colours, looked at by eye.
  What it found, fixed. The long name pushed ten pages wider than 320 px (in headings, labels, a
  filter, the Remove button and back links). Now text in the page breaks a word that can't fit
  (`overflow-wrap: break-word` on `main`), and buttons, filters and back links break anywhere
  within the page's width. "Anywhere" on all of `main` was tried first: it let the Manage tiles
  shrink until "Settings" split, which the split-word check caught. Known threats scrolled
  sideways at 640 px: a hidden column label in the scrolling table was placed outside the
  scrolling box. The box is now its own positioned box. The agent review found the first version's
  check let all of that pass; it also asked for the stricter focus, reach, status, stop and safety
  checks above. A second review found the focus check passed a card's own shadow and outlines that
  can't be seen, and the baseline and deletion tasks could pass on an error page; fixed as above,
  and a tile with its outline removed now fails. Final runs: the five-day demo run, 42 pages and 3,130 focus stops; a new machine,
  33 pages and 1,242; no failures; the axe scan still finds nothing. The demo run has no change to
  accept as a baseline and no finding with a step in order (analysed by an older version), so
  those two steps wait for the fresh fleet.

  **The review's acceptance checks** (docs/ui-design-review-2026-12-10.md), each ticked or noted;
  the fleet run settles the open ones.
  - *Phone view (390 × 844 and 400 % zoom: open the most urgent server at once; every navigation
    destination found without guessing that something scrolls).* Reflow passes at 320 and 640 px
    on every page. Open: looking at the fleet's pages at 390 × 844 and 320 px, with real results.
  - *51-finding server (explain the main incident, reach the first new critical finding, jump to
    its evidence in a few interactions).* The overview's link opens the finding's row and the
    keyboard goes on to its evidence (the keyboard check). Open: the 51-finding server on the
    fleet, counting the steps; the explaining is John's.
  - *Estimate (good coverage told apart from old or partial; one severity term on every page).*
    Open: the fleet's pages, and tasks 2 and 3 of the screen-reader script.
  - *Running check (read the output, move away and back, stop it, nothing moving on its own).*
    Started and stopped by keyboard on a new machine, its record saying stopped; "Only when I
    press Refresh" stops the reloads. Open: task 7 of the screen-reader script.
  - *Keyboard and errors (skip the navigation, complete each form, reach every problem, back to
    the field with what was typed kept; tabs, history, headings and page announcements tell
    destinations apart).* Done by the keyboard check: the skip link is the first stop on every
    page; the tasks' forms are completed by keyboard; a refused form puts focus on its problems,
    a problem's link puts focus in its field, and what was typed is kept. A look at every page's
    title found a server's two views sharing one, and every check of the same servers too: a
    server's title now names its view, and a check's says what it checked (or how many servers,
    past three, since it's said at each reload) and when it started. The keyboard check fails
    pages with one title and a different heading or view; two checks of the same servers have
    the same heading, so their titles rest on `test_web_app.py`. Open: task 9 of the
    screen-reader script.
  - *Regression checks.* Contrast: the axe scan's colour-contrast rules pass in both themes.
    No-script use: the pages run no scripts (the content security policy forbids them), so every
    task above was done without one. Hostile text and "incomplete coverage never reads as clean"
    keep their tests (`test_web_app.py`).
  The screen-reader task script is plans/ui-screen-reader-script-2026-12-13.md: nine tasks with
  what to listen for, for Orca with Firefox and VoiceOver with Safari. Its agent review found
  claims the pages can't meet (a landmark left off the Servers page, a status message expected
  to speak on its own with no script, a form the browser itself stops, the state right after
  Stop) and gaps (headings, a second form's errors, a status outcome); the script now asks for
  what the pages do. It first marked one result as expected to fail: nothing told a
  screen-reader user which text came from the server. Now a visually hidden "From the server:"
  starts each such box (John, 2026-12-13), left off boxes whose words came from the AI advisor
  or the check itself, and out of copied text.

- **U.11 Status messages as notices** (John, 2026-12-21). U.2a gave errors, warnings and
  information a boxed style, but the messages that say how something went stayed plain text and
  were easy to miss: "Saved." in Settings, the changed password, the account made ready, an
  update's steps and outcome, and the line on a running check. Each becomes a notice, and a fourth
  style, success, says that what was asked for was done.
  **As built:** success is the brand's green with a check mark, never the colour of a result, so
  it doesn't read as "this server is clean". It's used only when all of it worked. A purge that
  deleted nothing or left a file behind, and a threat update that stopped, left something out or
  stopped using something, isn't green; a check for updates that didn't finish, and an update that
  couldn't be prepared, are errors. The evidence key, shown to be copied, isn't a status message
  and stays as it is.
  After the two agent reviews: the purge with files left behind and the threat update with a note
  (both had been green), the errors' `role="alert"`, a server offering the key already confirmed,
  and two contradictions on the Updates page. Just after an update is started, it no longer also
  shows an earlier attempt's progress or outcome; and once a request is taken back, it no longer
  goes on saying the service was asked to install it (`updates.cancel` records "taken back", and
  logs a line when it can't).
  **Second part** (John, 2026-12-21, from the plan he approved on 2026-12-20): every action that
  sends someone back to a page says there what it did, and a fifth style, started, says that
  something is under way. **As built:** the action's redirect carries a fixed code (`?done=`),
  whose words are in `checker/web/notices.py`. Nothing else from the address is
  shown. After the agent review, the code is also remembered for the session that did it until
  it's shown, once, so an address kept, reloaded or sent to someone claims nothing. Changing
  nothing isn't green; a server added without its password being saved, and two-factor turned
  off, are warnings. A running check says "Check started", "Under way", "Stopping" or, once ended, "This was stopped", from its own state and not a code. Started has a blue of its own,
  since the existing blue-green is the Low result's colour. Pasting an SSH agent's key gets no
  notice: it goes back to step 2, which names the key.

- **U.12 Tables beside a long value** (John, 2026-12-23, from the Activity page on a laptop: dates
  on five lines and "From" cut off; fix asked for 2026-12-24). **As built:** a column is never
  narrower than its longest word, so one long path or server name stretched its own column and
  crushed the rest, in all five `.record` tables. Columns are capped (14rem, 11rem on a narrow
  screen) and a longer word breaks; a date takes one line, or two on a phone. The review found the
  cap also squeezed a column that holds a list (40 servers in one check), so on a wide screen the
  one such column in a table (`.roomy`: Servers in Checks, What in Activity, "Applies to it" in
  Threat updates) takes the room the others leave. Left as they are: a long server name or a full
  IPv6 address can break mid-word, and a wide table still scrolls inside its box on a phone.
  Measured from 320 to 1366 px in Chromium and Firefox; not in Safari.

U.1 and U.2 can start now and run in parallel. U.4 goes before U.5 and U.5b so they use the
settled band words; U.5 goes before U.5b, whose steps link into it. U.3b can go any time.

## Decisions

Each has a recommendation; settled ones are marked.

1. **Removed servers on the fleet page.** SETTLED (John, 2026-12-12), as recommended: the
   default list shows current servers only, and removed ones get their own "No longer checked
   (1)" filter, so the headline's count and "All" agree.
2. **How prominent the percentage stays.** SETTLED (John, 2026-12-12), as recommended and as
   drawn on the canvas "Estimate block: today vs proposed" (Claude design artifact
   JDf2qfwDHYpx12Utknt6PG, the Proposed board): the band's words lead and get larger; the number
   moves into a "Model estimate" panel beside the headline, with the checked time, the coverage
   state and a "What this estimate means" link. An old or partial check is flagged in the panel
   and in a line under the verdict. The canvas's wording for that line and the age that counts
   as old were placeholders; U.4 proposes the real ones. SETTLED (John, 2026-12-12), as
   proposed: old means past the existing `stale_after_days` setting (3 days by default), the
   same test that already says "This server hasn't been checked recently."; that sentence is
   the line under the verdict, and a partial check gets "Part of this server couldn't be
   checked."
3. **Band words.** Today a server's band is "Strong signs of a break-in" in its headline
   (`wording.py` VERDICTS), "Strong signs / Warning signs / No strong signs" in filters and
   counts (TONE_NAMES), the scale under the estimate reads "Unlikely / Possible / Likely / Very
   likely", and the reports name the bands Critical / High / Elevated / Low. Findings use "Very
   serious / Serious / Worth a look / Minor".
   SETTLED (John, 2026-12-12): today's four headline phrases are the one name for each band
   everywhere: "Strong signs of a break-in" (Critical), "Signs of a break-in" (High), "Some
   warning signs" (Elevated), "No strong signs of a break-in" (Low). Filter pills and counts use
   them unshortened; the scale's Unlikely-to-Very-likely labels go; the reports print the phrase
   beside the band name ("Elevated: some warning signs"). "Needs a closer look" and "No longer
   checked" stay as they are. Low keeps "No strong signs" despite its near-match with Critical:
   it doesn't promise a clean server. Findings keep their own scale, labelled as rating the
   finding. The original recommendation, for the record: each server band gets one
   name used on every page and in the reports (the PR proposes the exact words for John to
   pick); findings keep their own scale, since a finding's severity isn't a server's verdict,
   with a label saying what it measures.
4. **Updates on a running check.** SETTLED (John, 2026-12-12), his own design: a slow default
   so people have time to read, each person's own rate, and a Refresh button that updates at
   once. The choices are every 15 seconds, 30 seconds, 1 minute, 2 minutes, or "Only when I
   press Refresh"; the default is 30 seconds (John's pick over the 1 minute I proposed). The
   choice is kept with the account, so it follows the person to any browser (a migration), and
   is set by a small form on the running-check page. Each update lands at the newest output
   (`#latest`); the last update's time shows beside Refresh. No script. (My first proposal, 10
   seconds with a "Pause updates" link, was not taken.)
5. **What gets grouped.** SETTLED (John, 2026-12-12), as drawn on the canvas's "Findings
   proposed" board: findings from the same check and variant share one card (explanation,
   known-threat line and advice once; a row per finding with its F-number, summary, excerpt and
   evidence link; the first row open). Chains aren't a second kind of group: each finding in one
   gets a "Linked with F-31" line. John added that the attack's sequence needs a display of its
   own, with times, since its pace helps an admin judge whether a person or a program did it:
   step U.5b, which became the server page's default view. Then (John, 2026-12-12): the
   finding cards and the evidence page merge into one "Findings and evidence" view (U.5).
6. **The top bar on a phone.** SETTLED (John, 2026-12-12), over my recommendation to wrap: a
   one-row bar with Servers, Checks and a "More" menu (a `details` disclosure, no script) holding
   Known threats, Manage, Activity and Sign-in security, as drawn on the canvas's "Phone top
   bar: More menu" board. John's reason: on a phone the admin has usually just been told
   something is wrong and is away from work, so the critical information must lead. Follow-up
   (John, 2026-12-12): from any other page it must be obvious how to get back to it; see U.3.
7. **Where help lives.** SETTLED (John, 2026-12-12), as recommended: short help text inside the
   product on five topics (scanner account setup, confirming a host key, what the estimate
   means, how long evidence is kept, recovering access), each linked from where it comes up,
   plus one Help page gathering them. No Markdown renderer, no dependence on the repository's
   files. The Help page is reached from the phone's More menu and the footer on a computer,
   not the top bar.
8. **Hands-on testing.** SETTLED (John, 2026-12-12), as recommended. I run the axe scan, the
   scripted keyboard runs of the review's tasks, and the 320 px and 400 % zoom screenshots. John
   does two screen-reader runs from a short task script I write: Orca with Firefox on the Linux
   laptop and VoiceOver with Safari on the MacBook. Sessions with two or three real admins after
   U.5 and U.5b are optional input for a later round, not a gate. Windows: not now, but before
   an organization that works on Windows adopts the tool it must be tested there too (John):
   NVDA, and JAWS if they use it, with Edge or Chrome.
