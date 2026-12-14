# Screen-reader task script (U.10-2)

For the two screen-reader runs in plans/ui-polish-plan-2026-12-12.md, decision 8: Orca with
Firefox on the Linux laptop, and VoiceOver with Safari on the MacBook. Each run is about 45
minutes. The tasks follow the design review's validation plan
(docs/ui-design-review-2026-12-10.md): navigation, headings, tables, disclosures, errors, status
announcements, finding severity and evidence source labels.

Run it against the fresh demo fleet, signed in as the demo account, with a check that can be
started (one server is enough). Keep your eyes off the screen where you can: the point is what's
said. For each task, note **pass**, **fail** or **unclear**, and a few words on anything said
wrongly, twice, or not at all. Paste the notes back and I'll turn each failure into a fix.

## Before starting

- **Orca:** Firefox, Orca on (`orca` from a terminal, or your shortcut for it). Orca's key is Insert, or Caps Lock with the laptop
  layout. Orca reads pages in browse mode; Orca+A switches to focus mode for typing and back.
- **VoiceOver:** Safari, VoiceOver on (Command+F5). In Safari's settings, under Advanced, turn on
  "Press Tab to highlight each item on a webpage", or Tab skips links. VO means Control+Option.

| To | Orca (browse mode) | VoiceOver |
|---|---|---|
| Read from here on | Orca+; (laptop) or keypad + | VO+A |
| Next heading | H (1 to 6 for a level) | VO+Command+H |
| List of headings | Alt+Shift+H | VO+U, then arrows to Headings |
| Next landmark | M | VO+U, then Landmarks |
| Next form field | F | VO+Command+J |
| Next table | T | VO+Command+T |
| Move in a table | Alt+Shift+arrows | VO+arrows |
| Press a link or button | Enter | VO+Space |

If a key does something else on your setup, use the list of headings or the rotor instead and
note it.

## Tasks

1. **Finding your way on the Servers page.** Open the Servers page.
   - Listen for: the page's name as it loads ("Your servers"); "Skip to main content" as the
     first thing Tab reaches; landmarks for the top bar, the main navigation, the "Needs
     attention now" strip and the main content; one top heading that says how many servers need
     a closer look.
   - Do: find the server that needs action most, using headings or the list, and open it.
2. **What the estimate means.** On that server's page:
   - Listen for: the page's name says the server and the view ("what happened, in order" or
     "findings and evidence"); the verdict words (such as "Signs of a break-in") before the
     percentage; the "Model estimate" heading with the number, how long ago it was checked, and
     whether it may be out of date or only partly covered.
   - Judge: could you tell a low estimate from good coverage apart from a low estimate that's
     old or partial, by ear alone?
3. **Severity and folds.** Move to the findings (switch views with the "Views of this server's
   results" links if needed).
   - Listen for: each finding's rating word ("Very serious", "Serious", "Worth a look", "Minor",
     "For information") said with it; each fold says whether it's expanded or collapsed, and changes
     when you press it.
4. **Evidence and where it came from.** Open one finding and read its evidence.
   - Listen for: each line of evidence is named ("Line 1 of F-3's evidence"); where it was found
     (a log or file) comes before it.
   - Judge: can you tell which text came from the server (and so could have been written by an
     intruder) from the tool's own words? On screen that's a shaded box; check it's said too.
   - Do: follow "See F-n in order" if there is one, and say where you land.
5. **Tables.** Open Checks, then Manage > Threat updates.
   - Listen for: each table is named; moving across a row says each column's heading with the
     cell.
6. **A form with mistakes.** Manage > Add a server. Type a name, an address with a space in it,
   and leave the account empty. Confirm with your password and send it.
   - Listen for: "There's a problem" read first, with the list of problems; each problem is a
     link.
   - Do: follow the address problem's link. Listen for: focus lands in the address field, which
     says its label, that it's invalid and what's wrong. What you typed is still there.
7. **A running check.** Check your servers > Start checking.
   - Listen for: the check's page names what it checks; "This page updates every …" is said
     without having to look for it.
   - Do: under "Update running checks' pages", choose "Only when I press Refresh" and save. Read
     the latest output, Tab away to the top bar and back. Nothing should jump or re-read on its
     own. Press Refresh: listen for where reading starts.
   - Do: "Stop this check". Listen for: the state says it's stopped.
8. **Deciding what's normal.** On a server with changes, "Decide what's normal here".
   - Listen for: what accepting does (what changed stops being reported); what would stop being
     reported, each fold with its counts; the reason field's label ("Why these changes are
     expected").
   - Do: don't press "Accept" unless the fleet's story needs it.
9. **Telling pages apart.** Go Servers, a server, Checks, Manage, then back twice.
   - Listen for: each page's name as it loads is different, and Back says the one before.

## Notes

| Task | Orca + Firefox | VoiceOver + Safari |
|---|---|---|
| 1 Servers page | | |
| 2 Estimate | | |
| 3 Severity and folds | | |
| 4 Evidence | | |
| 5 Tables | | |
| 6 Form with mistakes | | |
| 7 Running check | | |
| 8 What's normal | | |
| 9 Pages apart | | |
