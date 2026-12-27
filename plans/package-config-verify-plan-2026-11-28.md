# Checking changed config files against the distribution's own packages (2026-11-28)

Issue #250. Draft 1; all four decisions settled by John on 2026-11-28.

## The problem

On Rocky 9, a routine `dnf upgrade` (178 packages, the deploy-day proof's patch step) raised:

| Finding | Band | File | What rewrote it |
|---|---|---|---|
| `pam.changes` "A PAM line was added" (a `pam_debug.so` line) | **high** | `/etc/authselect/switchable-auth` | authselect regenerating its files |
| `net.config` "A network configuration file was changed" | medium | `/etc/authselect/nsswitch.conf`, `/etc/nsswitch.conf` | authselect |
| `persistence.changes` "A systemd file changed" | medium | `/etc/systemd/system.conf`, `/etc/systemd/user.conf` | the systemd package |
| `persistence.changes` "A new systemd file" | medium | `/etc/systemd/system.conf.d/00-tuned.conf` | the tuned package |
| `persistence.changes` "A startup file changed" (mode) | medium | `/etc/rc.d/rc.local` | a package update |

A package from a vendor repository did the same: PGDG's `postgresql17-server` ships
`/etc/pam.d/postgresql`, read as two more high "PAM line added" findings.

Servers patch every week, so every Rocky, Alma and RHEL server can move this way after ordinary
patching. Ubuntu showed only low findings for the same kind of change.

#189 solved this for PAM modules. When a module changed, the checker's own machine fetched the
distribution's signed package for the version the server reports and compared the file. A match
became a low "updated by the distribution's own packages". These are the same kind of files,
config and start-up files rather than modules, so the same idea should carry over. The one
exception is authselect's output, because no package ships those files as written.

## The idea

Two parts:

1. **Package-owned files.** When a changed or new file in one of the three checks above belongs
   to a package, verify it the way #189 verifies a PAM module: same keys, same trust rules, same
   cache, and the same "held to the baseline" rules. On the RHEL family the signed rpm header
   lists every file's SHA-256 and mode, so only a ranged download of the header is needed. On
   Ubuntu, as for PAM, the `.deb` itself is needed. A match is the distribution's own file. A
   mismatch, an unknown owner or no package found leaves the finding as it is today.
2. **authselect's files.** `/etc/authselect/*` (and `/etc/pam.d/*-auth` and
   `/etc/nsswitch.conf`, which are links to them) are generated from a profile in the
   `authselect-libs` package, with the features named in `/etc/authselect/authselect.conf`. To
   verify them, the checker would render the profile from the **signed** package with those
   features and compare. The server's own templates are never used, since root can rewrite them
   (the lesson of #186 and #188). The features come from the server, but they can only choose
   among the vendor's own template text, not add lines. A change of features is itself worth a
   finding (`authselect.conf` changed), and that stays.

Nothing the server says is ever trusted as evidence. As in #189, the server's claims (owner,
version, architecture, features) are only used to **find** what to compare against.

## What is trusted

The same as #189: the distribution keys shipped inside the checker (Ubuntu's archive key;
Rocky's and Alma's release keys, each checked against two sources). RHEL itself stays "can't
check" (its packages need an entitlement), as for PAM. A vendor repository's packages (PGDG,
Docker, NodeSource…) are signed with keys the checker doesn't ship: see decision 2.

## Steps (one pull request each)

### P.1 By hand, offline, from the laptop (no product code)

The committed golden case `tests/golden/deploy-rocky9.json.gz` holds the changed files' hashes
and every package's installed version. It doesn't yet say which package owns which of these
files (that is P.2), so P.1 takes the owner from the distribution's own file lists. For each
file in the table:

- Confirm the snapshot keeps the hash of the file's **raw** bytes, not only of its masked text.
  The verifier needs the raw hash.
- Fetch the package's signed header for that version (as V.1 did for `pam`), check its
  signature, and compare the header's digest and mode with the case's.
- For authselect: fetch `authselect-libs` at its version, read its profile's templates, render
  them with the case's features by authselect's own rules, and compare with the case's hashes
  for `/etc/authselect/*`. Write down the template syntax met (conditions, includes) and whether
  a small renderer can follow it exactly.

The results go into this plan. If the authselect render can't be made exact, part 2 changes
(decision 3).

**P.1 results (2026-11-28, offline from the laptop, no product code).** Against the committed
`deploy-rocky9` case (Rocky 9.9), using the checker's own verifier (`checker.verify.Verifier`)
for the signed headers:

| File | Package (baseline → patched) | Baseline | Patched |
|---|---|---|---|
| `/etc/systemd/system.conf` | systemd 252-67.el9_8.6 → 252-79.el9_9.1 | match | match |
| `/etc/systemd/user.conf` | systemd, the same | match | match |
| `/etc/systemd/system.conf.d/00-tuned.conf` | tuned 2.28.0-1.el9 (new file) | — | match |
| `/etc/rc.d/rc.local` | systemd (not `initscripts-service`) | match | match |

All were signed with Rocky's release key. So **part 1 works as planned**, with two notes:

- Several of these files have no `sha256` in the snapshot, only `content_sha256`, which is the
  hash of the lines as the collector sent them, each ending in a newline. That equals the raw
  file's hash when nothing was masked and the file ends in a newline, as all four do. When a
  secret was masked, the hashes differ and the finding stays, which is the safe direction.
- `rc.local`'s finding was a mode change with the content unchanged, so it needs the header's
  `FILEMODES` (P.3).

**authselect:** both `authselect-libs` packages (1.2.6-3, 1.2.7-1) were downloaded, and every
template in them (30 and 33) matches the signed header's digest. 1.2.7 adds `switchable-auth`
to each profile, and that file is #250's high "PAM line added": a new vendor file. The template
syntax is small: `{include if F}`, `{exclude if F}`, `{if F:a|b}`, `{if not F:x}`,
`{continue if F}`, `{stop if F}` and `{imply F if G}`, matched by one regular expression in
`libauthselect.so`. But three things block a direct comparison:

1. **Each generated file starts with `# Generated by authselect on <date and time>`** (from the
   library), so its hash can't be reproduced. The comparison has to be of the rules: the
   rendered template's lines, in order, against the server's, allowing only authselect's two
   header lines, with any date.
2. **The snapshot doesn't keep a PAM file's rules in order** (`pam_rules` is keyed by the rule's
   text), and `nsswitch.conf` only as a hash. P.2 must send authselect's files as ordered lines.
   They hold no secrets: rules, module names and options.
3. **`/etc/authselect/authselect.conf` (the profile and its features) isn't collected.** The
   plan's safety rests on a change of features being its own finding. Without it, a server
   switched to weaker features would read as a low update. P.2 must collect it as a watched
   file, with its own finding when it changes, and P.5 must take the features from the
   baseline's copy unless that change was itself reported.

Whether the render is exact can only be shown with these ordered lines, so that check moves to
the start of P.5, on a real server's collection. Decision 3's fallback (keep the band, add a
note) still applies if it isn't exact.

### P.2 Collector: owners for more paths

Also, for part 2 (from P.1): `/etc/authselect/authselect.conf` as a watched file (a change is
its own finding, medium, since it changes how logins are checked), and authselect's generated
files (`/etc/authselect/*`, which `/etc/pam.d/*-auth` and `/etc/nsswitch.conf` link to) as
ordered lines.

The collector already sends PAM module owners (`pam_module_owner`, V.3). It will also send
owners for the files these checks read in a fixed list of places: `/etc/pam.d`,
`/etc/systemd`, `/usr/lib/systemd`, `/etc/rc.d`, `/etc/udev`, `/usr/lib/udev`,
`/etc/nsswitch.conf`, and the other network files `net.config` reads. They use the same rules as
V.3: bounded, merged-`/usr` form, and "complete" only when the counts agree. This is a
snapshot-version bump.

**Split (2026-11-28):** P.2a is the owners, which is all part 1 needs. P.2b is authselect's
pieces (`authselect.conf` watched, with its own finding, and the generated files as ordered
lines), so part 1 (P.2a → P.3 → P.4) can ship first.

**P.2a as built:** the collector sends `config_file_owner` records and a
`config_owners_summary` from the same package-ownership map as the PAM owners (one read of
dpkg's lists or rpm's database). The owner emitter is shared (`send_owners`), and PAM's is
unchanged. The places covered are those the PAM, persistence and network modules read under
`/etc`, built from the modules' own lists: `/etc/pam.conf`, the cron, start-up, hook and
network files, and anything below `/etc/pam.d`, `/etc/systemd`, `/etc/udev`, `/etc/security`
and the cron, start-up, hook and firewall directories. Only files that are there and aren't
directories are sent, at most 4,000. A planted list line with a NUL is skipped, never an
error. **Not under `/usr/lib`** (systemd units, udev rules, dnf plugins): those are already
low when their package changed, and are a thousand or more files; a change with no package
change there stays medium (a tamper case), for later. The
snapshot keeps them in `live["config_owners"]`, never compared, and believed complete only
when the count adds up (snapshot version 19).

### P.3 Verifier: any file, and its mode

Generalise `checker/official.py` from PAM modules to a target list per check. Add mode checks on
the RHEL family (the header's `FILEMODES`) and on Ubuntu (the `.deb`'s tar entry). Results keep
one cache and one run cap (`verify.seconds_per_run`).

**P.3 as built (2026-11-28):**

- **Modes.** The rpm header's `FILEMODES` and the `.deb`'s tar entries now give each file's
  mode (permission bits, `"0644"`). The verifier's cache is at format 3, so older entries are
  fetched again. `compare_mode` says whether a file whose content matched also has the
  package's mode.
- **Targets.** `config_targets` lists the files to check in the sections the three checks
  compare (`pam`, without its modules; `cron`, `systemd`, `startup`, `hooks`;
  `network_files`): those added, or changed in content or mode, since the baseline, that a
  package is recorded as owning now. Not included are authselect's generated files (part 2)
  and a file cut short. The hash is `sha256` when sent, else `content_sha256`.
- **Same rules as PAM.** Each is checked by the same rules as a PAM module (held to the
  baseline's system, release, owner and architecture), with the owner read from
  `live["config_owners"]`.
- **Results.** A content match also needs the package's mode, or the outcome is
  `mode_differs`. When the mode isn't known it's `matched` with `mode_unknown`. Results go
  under `config_files`, kept apart from `files`, which the PAM checks read as modules
  (`OFFICIAL_VERSION` 7). Verification runs when there are config targets even with no PAM
  ones.
- **Real data, offline.** On the `deploy-rocky9` case, with its owners added by hand (it
  predates P.2a), the real verifier against Rocky's servers gives:
  - `system.conf`, `user.conf`, tuned's drop-in and `rc.local` (mode included): matched
  - PGDG's `/etc/pam.d/postgresql`: not checked ("isn't in rocky's repositories",
    decision 2)
  - the 59 PAM module results: unchanged

**P.3 review fixes:**

- **The raw hash.** A text hash (`content_sha256`) counts as the raw file's hash only when the
  bytes it covers equal the file's size. The snapshot now counts them (`content_bytes`,
  snapshot version 20). Without this, a file missing its last newline, which disables cron's
  last job, would match the package's file. When both a walk `sha256` and a text hash are
  there and differ, the file isn't checked.
- **Owner.** A file whose owner (uid or gid) changed since the baseline, or that isn't owned
  by root at all (an added file has no baseline to compare with), is never `matched` but
  `owner_differs`, as for PAM modules. For example, a package's exact cron file owned by the
  web server's account.
- **Masked text.** A text hash with anything masked in it isn't taken as the raw file's,
  whatever its length (`content_masked`). A walked file whose walk hash and text hash
  disagree is checked by the walk's hash, so a mismatch still shows, but it is never
  `matched` on it.
- **Bookkeeping that read only the PAM results.** Config results now count for asking again,
  the run's time and the out-of-reach breaker (`summary`), and the newest version seen
  (downgrades). A mode change is recorded on the result (`mode_changed`).
- **Release note for the version that ships this.** The verifier's cache moves to format 3,
  so a fleet's first run after upgrading fetches every package again. On Ubuntu those are
  whole `.deb` files, now including large ones such as `systemd`. Some servers may run out of
  `verify.seconds_per_run` on that first run and be checked first on the next.
- The committed `deploy-rocky9` case predates `content_bytes`, so its text-hash-only files
  (`system.conf`, `user.conf`) can't be re-run offline now. P.6's real run shows them.

### P.4 Checks use the results

`pam.changes` (lines in a package-owned `pam.d` file), `persistence.changes` and `net.config`
read the stored results. A match becomes low "updated by the distribution's own package" (as for
PAM modules, decision 4). Everything else is as today.

**P.4 as built (2026-11-29):** `checker/checks/packaged.py` is shared by the three checks.

- **When a result counts.** `config_result` takes a file's result only when it is for this
  very file: the hash or link compared is the one collected now. `explains` accepts a
  `matched` that isn't moved back below the baseline's version or one seen since, and isn't
  a mode change with the package's mode unknown. A file from a package installed since the
  baseline counts too, since its install is `software.packages`' to report.
- **persistence.changes and net.config.** An explained file is counted into one low finding
  per check, "Cron, systemd, start-up and hook files (or Network configuration files) updated
  by Rocky Linux's own packages" (`package_update`), as `pam.changes` does for modules.
- **pam.changes.** The added or removed lines of an explained `pam.d` file are counted the
  same way ("PAM configuration files updated by…"). A line that runs a program (`pam_exec`)
  stays high.
- **Vendor files.** A vendor package's file (decision 2) keeps its band, with "(from
  postgresql17-server, which isn't the distribution's: not checked)".
- The deploy-day proof counts `package_update` as the patch step's.

**P.4 review fixes:**

- **A match isn't an update.** Security review: an intruder putting the vendor's file back over
  an operator's edit (a `pam_faillock` line, a stricter firewall) made a file that matches its
  package, and that read as a low update. A changed file now counts as an update only when its
  baseline copy (hash and mode) was also its package's own file for the baseline's version
  (`baseline_was_package`, from one more lookup that the run's memo caches). Otherwise it
  keeps its finding, the removed PAM line included.
- **Deleted files put back.** The verification review found the same attack by deletion: an
  operator deletes a vendor PAM, cron or unit file to turn it off, and an intruder restores
  the signed file. An added file now counts as an update only when the package for the
  baseline's version had no such file (`baseline_lacked`). A failed baseline lookup carries
  its "ask again" flags, and `OFFICIAL_VERSION` is 8, so older results are checked again.
- **New packages.** A file from a package installed since the baseline isn't an update: the
  install is the server's own (forgeable) record, and a genuine cron file or unit may run what
  the intruder put elsewhere. These are counted into one **medium** finding per check
  (`package_new`), as for new PAM modules.
- **Versions.** Versions that can't be ordered aren't an update (`older_than_seen` must be
  False), as for PAM modules.
- **Scoring.** The grouped findings join no group, or they would cut unrelated findings that
  name the same paths (scoring version 6, golden versions moved, no score). Only a whitelist
  rule naming them hides them (`NAMED_ONLY`). They have plain-language wording, and carry
  `uncertain`.

**P.2b as built (2026-11-29):**

- **Collector.** The PAM module also sends `/etc/authselect/authselect.conf` when it exists.
- **Snapshot** (version 21). That file becomes the `authselect` section (`config`: profile and
  features, sorted), which is compared, and it is not read as PAM lines. The files authselect
  generates under `/etc/authselect/` are kept in order in `live["authselect_text"]`, at most
  2,000 lines each, never compared. That includes `nsswitch.conf`, which the network module
  sends: its lines serve only this, and it isn't parsed as anything else.
- **pam.changes.** A change of profile or features since the baseline is its own medium
  finding (`authselect_config`), saying what changed, for example "features removed:
  with-faillock". It has plain-language wording.
- **For P.5.** The features to render the profile with are the baseline's. A change of them
  is reported here, never folded into an update.
- **Review fixes.**
  - **The regression.** Keeping authselect's text skipped other modules' parsing for files
    under `/etc/authselect/`, so a sudoers `@include` there could hide a NOPASSWD rule. Now
    only the PAM module's files and the network module's `nsswitch.conf` are kept. The
    network module's early return is the only one, and a test covers it.
  - **Parsing.** `authselect.conf` is parsed as authselect parses it: a C string up to the
    first NUL, only C's whitespace trimmed. The item carries the file's hash, so any byte
    change counts as a change.
  - **Older collectors.** The collector now says in PAM's `config_dir` record whether it
    looked for `authselect.conf`. A collection without that marker (an older collector) gets
    a gap on the section, and the finding isn't raised against such a baseline. Without
    this, every Rocky host would read "added" after the upgrade.
  - **Untrusted text.** Text read twice with different contents, cut, masked, or past the
    line limit is kept as `None`, and a `config` read twice differently is marked
    `read_twice`.
- **What P.5 must refuse** (security review):
  - text that is `None` or missing, or that comes from another path than the one the
    finding's lines did (the `config_link`'s resolved path);
  - a profile starting `custom/`, whose templates are on the server and in no package;
  - a file name the profile doesn't generate;
  - a `config` marked `read_twice`.

### P.5 authselect (after decision 3)

Render the profile from the signed `authselect-libs` and compare, as P.1 proved. A match is low.
A mismatch, or features the profile doesn't have, keeps today's band.

**P.5's exactness check (2026-11-29, offline, on the third deploy-day run's Rocky case):**

- **Data.** The case (now in `tests/golden`, collected by the P.2b collector) has profile
  `sssd` with no features at both baseline and patched, authselect-libs 1.2.6-3 then 1.2.7-1,
  and the generated files in order. Each starts with two header lines (`# Generated by
  authselect on <date>`, `# Do not modify this file manually.`) and a blank line.
- **Rendering.** A small renderer of the template syntax (include/exclude, continue/stop,
  if/if not with alternatives, imply) over the profile in each signed package gives **exactly
  the files on the server: all 11 PAM files across both versions**, `switchable-auth`
  included. The comparison drops the three header lines, and the file's final newline is the
  template's last empty line. With a wrong feature set (`with-faillock`, `without-nullok`,
  `with-mkhomedir`) the render differs, so the comparison is no formality.
- **nsswitch.conf can't be compared yet, and the reason is a masking bug.** The collector's
  secret masking reads nsswitch's `passwd:     files sss systemd` as a password and sends
  `passwd:     [MASKED:password] sss systemd`, so P.2b rightly keeps no text for it. This is
  also a blind spot in the released checker: `passwd:` says where accounts come from, and
  changing its first source to another word of the same length (`files` to `ldap ` with a
  space) leaves the masked text, its hash and the size the same. Fix: masking must not treat
  nsswitch.conf's database lines as secrets (its own issue, before P.5 covers nsswitch.conf).

**nsswitch.conf after the masking fix (#265).** Its database lines are now sent unmasked,
but it still can't be checked by the render alone: authselect builds it from the profile's
template **and the server's own `/etc/authselect/user-nsswitch.conf`** (the maps the profile
doesn't set, with a fixed preamble; authselect's `authselect_system_generate_nsswitch`). That
file is the operator's, isn't collected, and isn't in any package. So nsswitch.conf is its own
step, P.5b, below.

**P.5 as built (2026-11-29): authselect's PAM files.**

- **The templates come from the signed package.** The checker's own machine downloads the
  whole `authselect-libs` rpm (about 290 KB; `checker/verify/rpm.py`, `Rpm.contents`). Its
  header's signature is checked with the pinned key, as for any header. Its payload's SHA-256
  must be the one that signed header gives (`PAYLOADDIGEST`), and every file taken from it must
  have the SHA-256 the header lists for its path. `Verifier.contents` keeps the verified
  templates in the same owner-only cache.
- **Rendering follows authselect 1.2.7's `template.c`** (`checker/authselect.py`). It is one
  pass, with text removed in place and the gaps squeezed out. An `imply` counts only from where
  it stands. Lines are trimmed on the right as `string_trim_right` does, never losing a line's
  first character. Conditions are followed only in the two forms every profile in both
  versions uses (`"feature"`, `not "feature"`), and anything else is refused. authselect's own
  template tests pass for those forms. The real templates (kept in `tests/data/authselect`,
  each one's SHA-256 as its header lists) give exactly the golden case's 11 files.
- **The check** (`official._check_authselect`). It covers an added or changed
  `/etc/authselect/{system,password,smartcard,fingerprint,switchable}-auth` or `postlogin`.
  - **A match.** The kept text must be authselect's preamble, then exactly the render: the
    installed version's templates, with the baseline's features. The file must be root's,
    mode 0644.
  - **Held to the baseline as in P.4.** A changed file's baseline copy must have been that
    version's output too (`baseline_was_package`). An added file must not have been made by
    that version (`baseline_lacked`). The version must be neither older than the baseline's
    nor older than one seen since.
  - **Refused** (left as today): no baseline; not Rocky or Alma; profile or features changed
    (the `authselect_config` finding reports that); a profile that isn't a plain name
    (`custom/`); settings read twice; text not kept whole; a template authselect-libs doesn't
    have; a condition not followed.
  - The results go in `config_files` with `generated_by: authselect`. `pam.changes` folds a
    matched file's lines into its low "PAM configuration files updated by Rocky Linux's own
    packages", worded "each as authselect builds it from the signed package".
    `OFFICIAL_VERSION` is 9.
- **On the golden case,** offline with the kept templates, `switchable-auth`'s `pam_debug`
  line moves from high into that low finding. The other four files changed only in
  authselect's dated first line and match at both ends.

### P.5b nsswitch.conf (John, 2026-11-29: before P.6)

authselect makes it from the profile's template plus the operator's `user-nsswitch.conf`
(`authselect_system_generate_nsswitch`). The file has a fixed comment, then the render, then
the user file with every line removed whose map name begins one of the profile's maps (C's
`strncmp`), after `# Included from /etc/authselect/user-nsswitch.conf`.

**Exactness on the real server (offline).** As the user file, glibc's own `/etc/nsswitch.conf`
was used, taken from the signed `glibc-2.34-283.el9_8`. (P.6's run showed that the image's
file differs from it only in its `passwd` and `group` lines, maps the profile sets, which
authselect leaves out; rebuilt from the server's own file, the result is the same, byte for
byte.) Built from it, the
generated file has exactly the collected size (3,012 bytes at the baseline, 2,980 patched).
Masked as that collector masked it, it also has exactly the collected hash, at both ends.

**As built:**

- **Collector.** The PAM module sends `/etc/authselect/user-nsswitch.conf` when it exists, and
  its `config_dir` record says whether it did (`user_nsswitch`).
- **Masking (version 8).** The nsswitch handling (#265) covers that file too. In those three
  files it also keeps a commented-out database line, but only when every word on it is a known
  source name: glibc's own file has `# passwd:    db files`, whose `db` would otherwise be
  masked, and authselect's own comment has `#     passwd: sss files # from profile`. Without
  that, neither file could be kept whole. A comment is free text, so any other word on it
  (`# passwd: Winter2026`, a pasted token) is masked as usual. `MASKING_TOUCHED[8]` is
  `network_files`.
- **Snapshot.** The user file is kept as authselect's text. It isn't read as PAM lines,
  **unless** a `/etc/pam.d` link leads to it (PAM then reads it as a stack), and the same now
  goes for `authselect.conf`. The marker goes to `live["authselect_user_nsswitch"]`, and is
  absent for older collectors.
- **The check.** `/etc/authselect/nsswitch.conf` (in `network_files`) is rebuilt with
  `authselect.nsswitch` and held to the baseline as the PAM files are. The user file must be
  known whole at both ends and **unchanged since the baseline**, because an edit there is the
  operator's (or an intruder's) change. An older collector's baseline leaves it unexplained.
  The user file is compared as text and by its hash, and text that wasn't UTF-8 isn't vouched
  for. The `/etc/nsswitch.conf` link counts as authselect's only when it points at that file,
  as it did at the baseline, is root's, and that file is an explained update. When it is a
  changed link, `config_targets` leaves it to this check, though glibc owns the path (glibc
  ships a regular file there, so nothing is lost). `OFFICIAL_VERSION` is 10.
- **Review fixes.**
  - A `/etc/pam.d` link to `user-nsswitch.conf` had its PAM lines dropped (both reviews).
  - Removing the profile's maps from the user file was quadratic on a large one. It is one pass
    now, checked against the old code on 200,000 random cases.
  - Commented lines are restricted to known sources, as above.
  - The user file is compared by hash as well as text.
- **Result.** `net.config` folds both into its low "Network configuration files updated by
  Rocky Linux's own packages … each as authselect builds it from the signed package".

### P.6 Proof and docs

Rerun the deploy-day proof (John, two Nanodes). Rocky's #250 findings should become low, and
Ubuntu's should be unchanged. Record the results here and in `docs/checks.md`. Then regenerate
the golden cases if the snapshot version moved.


**Part 1 on real servers (deploy-day proof, John, 2026-11-29):**

- **Rocky 9.** `system.conf`, `user.conf` and tuned's drop-in are now one low "Cron, systemd,
  start-up and hook files updated by Rocky Linux's own packages" (`package_update`). PGDG's
  `/etc/pam.d/postgresql` stays high with "(from postgresql17-server, which isn't the
  distribution's: not checked)", as decision 2 says.
- **rc.local stays medium, as it should.** The image had `rc.local` executable at the
  baseline (not the package's mode), and the update reset it. The baseline copy wasn't the
  package's own, so this reads as undoing an edit, and on Rocky an executable `rc.local` is
  how it is switched on.
- **Ubuntu 24.04.** The PostgreSQL package's own start-up file went into the medium "Cron,
  systemd, start-up and hook files from Ubuntu packages installed since the baseline"
  (`package_new`).
- **Left as they were.** authselect's files (`switchable-auth`, `nsswitch.conf`), which are
  P.5's; `/etc/resolv.conf` and Ubuntu's empty `ip raw` chain, which are reboot churn (DD.4);
  and Ubuntu's `02autoremove-postgresql` apt hook, written by a script, not shipped by the
  package.
- **No golden cases.** Writing them failed on both servers: `golden.shape` sorted findings of
  one check with and without a variant (fixed, with a test). So P.5's exactness check needs
  one more run.

**P.6 on real servers (deploy-day proof, John, 2026-11-29, after #268 and #269):**

- **Rocky 9.** All of #250's authselect findings moved into the patch step's low updates:
  - `switchable-auth`'s high "A PAM line was added" is now the low "PAM configuration files
    updated by Rocky Linux's own packages — 1 file(s), each as authselect builds it from the
    signed package: authselect-libs 1.2.6-3 -> 1.2.7-1".
  - `/etc/authselect/nsswitch.conf` and the `/etc/nsswitch.conf` link (two mediums) are now
    one low "Network configuration files updated by Rocky Linux's own packages — 2 file(s)".
  - Part 1's lows stay as they were: 56 PAM modules, and systemd's and tuned's files.
- **Left, as intended:**
  - PGDG's `/etc/pam.d/postgresql` stays high, a vendor package not checked (decision 2).
  - `rc.local` stays medium: its mode at the baseline wasn't the package's.
  - `/etc/resolv.conf` is reboot churn (DD.4).
- **Ubuntu 24.04.** Unchanged.
- **Golden cases** regenerated from this run, collected by the P.5b collector (masking 8).

**Repository files, as built (2026-12-26, #542).** The calibration's Rocky 9 deploy day read a
routine update of `rocky-repos` as five medium findings. `software.repository` now uses the same
check: files that match the signed package count into one low finding (John, 2026-12-26).
Signing keys stay medium. The same run reported `/etc/nsswitch.conf`, whose dates alone had
changed. `net.config` now passes over a file whose hash shows it is the same, and a link that
leads to a file that is collected.

**A service's own folders, as built (2026-12-26, #544).** AlmaLinux 10's `fwupd` ships
`/var/lib/fwupd` as 0700 and its service opens it to 0755 at each start, a medium finding on a
clean server. `package.changed` no longer reports a folder whose mode is exactly what the
package's own unmodified service sets (John, 2026-12-26). Anything that may override the service
leaves the finding.

#250's plan is done. Left outside it: reboot churn (DD.4), and vendor keys (decision 2,
later).

## Decisions

1. **Which checks get this?** DECIDED (John, 2026-11-28), as recommended: the three that fired (`pam.changes` for package-owned
   `pam.d` files, `persistence.changes`, `net.config`). Others, such as `sshd.config`, sudoers and
   `mail.relay`, can follow when a run shows them moving on a routine update.
2. **A vendor repository's packages** (PGDG's `/etc/pam.d/postgresql`). DECIDED (John, 2026-11-28), as recommended: not
   verified for now. The finding stays, and its summary says the file is a vendor package's and
   wasn't checked. Letting an operator pin a vendor's key in config, with its fingerprint, is
   possible later. Trusting keys found on the server is never an option, since root can import
   any key.
3. **authselect.** DECIDED (John, 2026-11-28), as recommended: render from the signed package (P.5), if P.1 shows it can be
   exact. If it can't, keep today's band and say in the finding that authselect regenerated the
   file, which the operator can check with `authselect check`.
4. **What a verified match becomes.** DECIDED (John, 2026-11-28), as recommended: low, as for PAM modules. The file did change,
   and an operator may want to see an update came through, but it is no sign of a break-in.

## Not in this plan

- `/etc/resolv.conf` rewritten at a reboot, and the empty `ip raw` chain on Ubuntu. Those are
  reboot churn, not packages (deploy-day plan, DD.4).
- Files an operator edited (a `%config(noreplace)` file that no longer matches its package).
  They stay as today, since that is a real change.
