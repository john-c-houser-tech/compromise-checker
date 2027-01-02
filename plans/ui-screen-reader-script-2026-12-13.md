# Screen-reader task script (U.10-2)

For the two screen-reader runs in plans/ui-polish-plan-2026-12-12.md, decision 8: Orca with
Firefox on the Linux laptop, and VoiceOver with Safari on the MacBook. Each run is about 45
minutes. The tasks follow the design review's validation plan
(docs/ui-design-review-2026-12-10.md): navigation, headings, tables, disclosures, errors, status
messages, finding severity and evidence source labels.

Run it against the fresh demo fleet, signed in as the demo account, with a check that can be
started (one server is enough). Keep your eyes off the screen where you can: the point is what's
said. For each task, note **pass**, **fail** or **unclear**, and a few words on anything said
wrongly, twice, or not at all. Paste the notes back and I'll turn each failure into a fix.

The pages run no scripts, by design, so nothing is announced while a page sits open: every
change comes with a page load. A status message is judged by whether it's found early when the
page is read from the top, not by whether it's spoken on its own.

## Before starting

- **Orca:** Firefox and Orca, both installed (Firefox isn't on the laptop yet). The laptop is on
  Hyprland, and Orca's own keys need support from the desktop that GNOME and KDE have and
  Hyprland may not: first try two minutes on any page (does H move by heading? does Orca+A
  switch mode?) before the run, and if not, say so and we'll pick another way. Without an
  Insert key, set Orca's keyboard layout to Laptop (`orca -s`), which makes Caps Lock the Orca
  key. Orca reads pages in browse mode; Orca+A switches to focus mode for typing and back.
- **VoiceOver:** Safari, VoiceOver on (Command+F5). In Safari's settings, under Advanced, turn on
  "Press Tab to highlight each item on a webpage", or Tab skips links. VO means Control+Option.
- **Both:** before starting a check, open Checks and, under "Update running checks' pages",
  choose "Only when I press Refresh" and save, so a running check's page doesn't reload under
  you. Task 7 tries the reloads on purpose.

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

1. **Finding your way.** Open the Servers page.
   - Listen for: the page's name as it loads ("Your servers"); "Skip to main content" as the
     first thing Tab reaches; landmarks for the top bar, the main navigation ("Main") and the
     main content; one top heading that says how many servers need attention (or a closer
     look). Then open Checks: when a server needs attention, a "Needs attention now" landmark
     comes before the main content there (it's left off the Servers page, which says it
     already).
   - Do: back on Servers, find the server that needs action most, using headings or the list,
     and open it.
2. **What the estimate means.** On that server's page:
   - Listen for: the page's name says the server, and, when the server has both views, which
     one ("what happened, in order" or "findings and evidence"); the verdict words (such as
     "Signs of a break-in") before the percentage; the "Model estimate" heading with the number,
     how long ago it was checked, and whether it may be out of date or only partly covered.
   - Judge: could you tell a low estimate from good coverage apart from a low estimate that's
     old or partial, by ear alone?
3. **Headings, severity and folds.** Pull up the list of headings on the server's page.
   - Judge: does the outline make sense on its own (the server, its estimate, its findings by
     section)?
   - Move to the findings (switch with the "Views of this server's results" links if needed).
     Listen for: each finding's rating word ("Very serious", "Serious", "Worth a look", "Minor",
     "For information") said with it, the same words in the filters and on Known threats; each
     fold says whether it's expanded or collapsed, and changes when you press it.
4. **Evidence and where it came from.** Open one finding and Tab onto its lines of evidence
   (with Orca, arrowing in browse mode may not say a line's name; Tab does).
   - Listen for: each line is named ("Line 1 of F-3's evidence"); where it was found (a log or
     file) comes before it.
   - Judge: can you tell which text came from the server (and so could have been written by an
     intruder) from the tool's own words? On screen that's a shaded box; a screen reader should
     say "From the server" before it (not before the AI advisor's reason, or a check's own
     progress lines, which are shaded but didn't come from a server).
   - Do: copy one line of evidence and paste it anywhere. "From the server" shouldn't come
     with it (worth checking in Safari especially).
   - Do: follow "See F-n in order" if there is one, and say where you land.
5. **Tables.** Open Checks, then Manage > Threat updates.
   - Listen for: each table is named; moving across a row says each column's heading with the
     cell.
6. **A form with mistakes.** Manage > Add a server > "Set every detail yourself", below the choices.
   Type a name, "not an address!" as the
   address and an account; leave the key file empty. Confirm with your password (and a code, if
   it asks) and send it.
   - Listen for: "There's a problem" read first, with the list of problems (the address, and the
     key file); each problem is a link.
   - Do: follow the address problem's link. Listen for: what's wrong with the address. Then press
     Tab, listen for the address field, which says its label and that it's invalid, and type in it.
     What you typed is still there.
   - Then sign out, sign in, and type a wrong code at the code step. Listen for: you're
     in the code field, and the problem is said once. Then type the right code to finish
     signing in.
7. **A running check.** Check your servers > Start checking.
   - Listen for: the page's name says what it checks and when it started; reading from the top,
     the state, then "This page updates when you press Refresh" before the controls.
   - Do: read the latest output, Tab away to the top bar and back. Nothing should move or re-read
     on its own. Press Refresh: listen for where reading starts.
   - Do: under "Update running checks' pages", choose "Every 30 seconds" and save; wait for a
     reload. Listen for: what's said at each reload, and whether it's tolerable. Set it back to
     "Only when I press Refresh".
   - Do: "Stop this check". Listen for: the state. It may still say running for a few seconds
     while the check winds down: press Refresh until it says stopped.
8. **Deciding what's normal.** On a server with changes, "Decide what's normal here".
   - Listen for: what accepting does (what changed stops being reported); what would stop being
     reported, each fold with its counts; the reason field's label ("Why these changes are
     expected").
   - Do: don't press "Accept" unless the fleet's story needs it.
9. **Telling pages apart, and status.** Go Servers, a server, Checks, Manage, Sign-in security,
   then back twice.
   - Listen for: each page's name as it loads is different, and Back says the one before. On
     Sign-in security, the headings list puts "New recovery codes" and "Moving to a new phone"
     under "Two-factor sign-in".
   - Do: Manage > Threat updates > "Get the latest threat updates". Listen for: the outcome
     comes just after the page's heading and its one-line note, reading from the top.

## Notes

| Task | Orca + Firefox | VoiceOver + Safari |
|---|---|---|
| 1 Finding your way | | Passed. "ACT" spelled out; nothing said the list's order |
| 2 Estimate | | Passed |
| 3 Headings, severity, folds | | Passed |
| 4 Evidence | | Passed. Long lines looked cut off; "See F-n in order" read from the top |
| 5 Tables | | Passed. "IT" in capitals spelled out |
| 6 Forms with mistakes | | **Failed:** the link reached the field, but typing did nothing |
| 7 Running check | | Passed. Refresh and each update read from the top |
| 8 What's normal | | Passed |
| 9 Pages apart, status | | Passed. Pages' names not said as they open |

**VoiceOver + Safari (John, 2026-12-30):** a first run with VoiceOver, on a saved demo fleet and a
local practice server. Fixed on `voiceover-fixes`: a problem's link goes to the words beside the box,
since Safari's focus on a box reached by a link takes no typing; what a link or an update lands on
takes focus; `<main>` no longer does (a heavy press on a link in it was lost); no capitals from the
style; evidence wraps from the start; one-box forms say a problem once, and "There's a problem" is
said once; clearer words and titles. John approved the wording the same day. The words beside a box can't take focus: the keyboard follows
VoiceOver onto anything that can, and out of the box.

**Tried again in Safari (John, the same day):** the form, the wrong code, "See F-n in order", the
updates and the heavy click work. A page's name isn't said as it opens (Control+Option+F2 says it).
On 2027-01-02, with a certificate the Mac trusts, Control+Option+Space on a link gave the same words
here and on nouriloop.com, without the name: that's Safari and VoiceOver on any site, and nothing to
change. A Mac's Force click opens Safari's preview of a link, on any site, unless it's turned off.
