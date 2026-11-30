# A deploy day on a clean server (2026-11-26)

Draft 1; all three decisions settled by John on 2026-11-26. From the outside technical evaluation of 0.1.6 (risk 3: "calibration on a thin corpus").

## The problem

Calibration (plan 2.10, `docs/scoring.md`) proves two things: a fresh server of each of the seven
images scores Low, and the detection proof's 30 behaviours are all found. Neither one covers the
day a real server is most likely to raise a false alarm: a deploy, when many ordinary changes land
together.

A deploy on one server can add packages, a vendor repository and its key, service accounts, a deploy
user with a narrow sudo rule and an SSH key, a systemd service and a timer, a new listening port, a
firewall rule, and a reboot for a new kernel. Each of these is a finding the tool is right to show.
The risk is how they add up. They come from different checks and name different things, so neither
the groups nor the per-check caps shrink them, and a deploy user who is created, given sudo and then logs in completes the
`new-account-escalated-used` chain (×5). That chain matches what both an attacker and a deploy tool
do.

This has happened once already, in a narrower form: Ubuntu's automatic updates replaced 46 PAM
modules on the demo's `staging-1`, and it read 99.96% (#185, fixed by #189's off-server
verification). A deploy is the same failure on a larger scale.

## What this plan does

It measures before it changes anything. A new proof does a scripted deploy on a clean server, the
way an administrator would, and records what the tool says about it three ways:

1. **Without notice** (no maintenance window, no rules for the deploy).
2. **With notice** (a maintenance window over the deploy, plus a few narrow whitelist rules naming
   what it added), on the same stored evidence. Re-scoring needs no new collection.
3. **After the new baseline is accepted** (`checker baseline accept`), on a fresh collection.

A safety test then makes sure the notice can't hide an attack: the detection proof's golden cases,
analysed with the same window and rules, must still find every behaviour and chain at its band.

Any fix comes after the numbers, each in its own PR, with its reason recorded under "Tuning" in
`docs/scoring.md`, as plan 2.10 did.

## The deploy

On Ubuntu 24.04 and Rocky 9 (the detection proof's two images), on a fresh Nanode set up by
`readonly_proof.set_up` as the other proofs do. Before the baseline, setup also creates `ops`: an
existing administrator with a login shell, a key and sudo, as most servers have. The deploy runs as
`ops` through sudo, not as root over SSH, so the root logins the harness needs for setup all come
before the baseline.

After the baseline, as `ops`, in this order:

| Step | Ubuntu 24.04 | Rocky 9 |
|---|---|---|
| Patch | `apt-get update && apt-get -y full-upgrade` | `dnf -y upgrade` |
| Vendor repository | PostgreSQL's PGDG apt repository and key | PGDG's dnf repository and key |
| Stack | nginx, PHP-FPM, PostgreSQL from PGDG | the same |
| Service account | `useradd --system --no-create-home --shell /usr/sbin/nologin appsvc` | `--shell /sbin/nologin` |
| App | a small program in `/opt/app`, a systemd unit for it listening on 8080, a backup timer | the same |
| Firewall | `ufw allow 443/tcp` | `firewall-cmd --permanent --add-service=https` and reload |
| Deploy user | `useradd -m deploy`, its key, `/etc/sudoers.d/deploy` allowing only `systemctl restart app` | the same |
| Config | an nginx site, a PHP-FPM pool, `pg_hba.conf` | the same |
| Reboot | `systemctl reboot` (the new kernel) | the same |
| Deploy tool | after the reboot, `deploy` logs in and runs `sudo systemctl restart app` | the same |

The patch step must move at least 10 packages, or the run reports "too few updates to count" and
fails as inconclusive, since a current image has nothing to upgrade. The proof records how many
moved.

## What the tool is predicted to say

From `docs/checks.md` and `docs/scoring.md`, before any run. The run confirms or corrects this
table, and the plan records the real one.

| Finding | Predicted band | Note |
|---|---|---|
| `software.packages` installed, upgraded | low, info | low groups become info inside a window |
| `software.repository` repo and key | medium | not covered by windows today |
| `account.log_changes` / `account.changes` for package accounts | low | the "install nearby" rule |
| the same for `appsvc` | low or medium | no terminal and an install nearby should make it low |
| the same for `deploy` | medium | it has a login shell |
| `ssh.authorized_keys` for `deploy` | high | any new key |
| `sudo.rules` for `deploy` | high | |
| `persistence.changes` for the unit and timer | medium | in `/etc`, written by hand |
| `net.listener` 8080, 80, 5432 | low | |
| `net.config` firewall | medium | |
| reboot | info | an operator's reboot |
| chain `new-account-escalated-used` for `deploy` | ×5 | new account → sudo rule → login |

With a 2% prior, two highs, four mediums and the chain go past 99%: Critical, without notice.

## What counts as passing

- **Without notice:** any score, High and Critical included, as long as the report's top
  contributors are the deploy's own steps, so a person can tell within a minute that it was the
  deploy (decision 1).
- **With notice:** Low, using one maintenance window and at most five whitelist rules. Each rule
  names its subject (an account, a path, a port, a repository file), and none uses a glob wider than
  one directory. The rules are kept as `tests/integration/deploy-whitelist.yaml`, so they also serve
  as the example of how an operator gives notice.
- **After the new baseline:** Low with no deploy rules, and nothing the deploy did still counting.
  This is the expected way to live with a deploy, and it is untested today. It tests whether
  log-based findings from before the new baseline count again. (Draft 1 said "no finding shown as
  new": nothing happens between the deploy's collection and this one, so nothing could be new, and
  one medium finding still leaves a 2% prior Low. Changed in DD.1 review.)
- **Safety:** the detection proof's golden cases (`tests/golden/detection-*.json.gz`), analysed with
  the deploy window (a one-off window over the cases' attack times) and the deploy rules, still find
  all their behaviours and both chains, and stay High or Critical. This test is offline and runs in
  CI from then on. (Since DD.4's window over work, John 2026-11-29: a behaviour the window made
  informational is still listed, judged at its own band; nothing is hidden by a rule, no chain
  the plain analysis finds is lost, and the band holds through the highs.)

## Steps

### DD.1 The proof

`tests/integration/deploy_day_proof.py`, built from `detection_proof.py`'s pieces (server, setup,
`collect`, `judge`, `report`, `--json`, `--golden`, sweep). It runs the deploy script on standard
input (as the detection proof does with its attacks), checks the patch count, collects, analyses
the three ways above, and prints a findings table for each. It adds the `ops` setup and the deploy
fixture `deploy-whitelist.yaml`. Unit tests cover the parts that run without a server: the
three-way judging and the table.

Cost: two Nanodes for under an hour, a few cents. John runs it, since I can't start Linodes.

**DD.1 as built** (2026-11-28):

- The proofs' shared setup already installs nginx and PHP-FPM, so the deploy's stack step adds
  PostgreSQL (from PGDG), and the site and pool steps add an nginx site and a PHP-FPM pool of the
  app's own.
- `ops` is explained in this proof's own host layer (`proof-ops-account`, added to a copy of
  `proof-whitelist.yaml`), not in the shared file: the demo's whitelist is built from that file.
- Automatic updates are off before the baseline, so the patch step is the only thing that moves
  packages. The count comes from the package manager just before it.
- Every analysis gets the off-server verifier, so patched PAM modules are checked against their
  packages; the baseline is analysed once for that reason too.
- "The deploy's own steps" is a table in the proof (`STEPS`): each step names the checks it may
  set off, and what their findings must mention (and, where given, their variant). Every account
  a finding names must be one the deploy made, and every path must hold the step's marker, so a
  finding about the deploy user and someone else isn't the deploy's. A medium or stronger
  contributor, or a chain other than `new-account-escalated-used` for `deploy`, that no step
  explains fails the "without notice" test.
- "Rules used" counts the notice's rules that hid a compromise finding that would otherwise have
  counted (not an informational one), and the report lists what each hid. The notice may not use
  `broad` or `**`. `deploy-whitelist.yaml` starts with eight guesses; the run shows which were
  needed.
- Automatic updates are turned off (`disable --now`), so they stay off across the reboot.
- The shared setup's test containers (Docker on Ubuntu, Podman on Rocky) are removed before the
  baseline: they have no restart policy, so the reboot would stop them and take their firewall
  rules with it, which isn't the deploy's doing.
- On Rocky, dnf imports PGDG's signing key into rpm's database, which names it only by its id.
  It counts as the deploy's only when a PGDG repository or key file shows in the same
  assessment. No notice rule can name it without hiding every later key import, so it is
  expected to count against Low on Rocky (a DD.4 question).
- The deploy script runs from a file with no standard input (as `bash -s`, apt's maintainer
  scripts could read the rest of it), and every apt call goes over IPv4 with retries.
- The golden case is the deploy's bundle against the first baseline, exported before the new
  baseline is accepted. It carries this proof's host layer (`ops` included) and the bundle's
  stored PAM results (`golden.export_case` gained both), so it scores what the proof judged.

### DD.2 The run

John runs the proof on both images with `--golden`. The results go into this plan: the real
findings table, the three scores, and every finding that went against the prediction. The golden
cases `deploy-ubuntu24.04` and `deploy-rocky9` join `tests/golden`, so CI pins the deploy day's
scores from then on.

**First run (2026-11-28, John):** both servers deployed and rebooted; the patch step moved 51
packages on Ubuntu 24.04 and 178 on Rocky 9. Neither got as far as the third judgement.

| | Ubuntu 24.04 | Rocky 9 |
|---|---|---|
| Without notice | Critical; 2 medium-or-stronger contributors not the deploy's | Critical; 11 not the deploy's |
| With notice | Critical; 7 rules used | Critical; 7 rules used |
| After the new baseline | not reached | not reached |

Two of the failures were the proof's own doing, fixed before the second run:

- **The golden case failed** ("a protected address survived scrubbing") on both, and that ended
  the run before the new baseline. The cause: snapshots keep the raw `/proc/net` route tables,
  which write the server's own IPv6 address (and its gateway and networks) in hex, and `scrub`
  replaced only plain and dashed forms. No check reads the route tables, so cases now leave
  their lines out, and `scrub` also replaces the hex forms of every address it finds. The four
  committed cases held the same lines (a deleted throwaway Linode's address, exported before the
  check knew IPv6 hex); they are re-cleaned, with the same expected results. A failed case is
  also now a by-product: reported, with the run going on, and its error says where without
  saying the address.
- **"Audit rules were removed and not loaded again" (high)** on both: the shared setup adds its
  audit rules with `auditctl`, which lasts only until auditd next loads its rules (the patch
  step's restart of it, or the boot). The proof now writes them to `/etc/audit/rules.d` and
  rebuilds `audit.rules` before the baseline, as the demo does and a real server keeps them.

What the run says about the tool, for DD.4 (the second run will confirm or add to it):

1. **On Rocky, the upgrade rewrites files the tool reads as hand-made changes.** authselect
   regenerates `/etc/authselect/switchable-auth` ("A PAM line was added", high, a `pam_debug`
   line), `/etc/authselect/nsswitch.conf` and `/etc/nsswitch.conf`; systemd's `system.conf` and
   `user.conf`, tuned's `system.conf.d` drop-in and `rc.local`'s mode change (medium). PGDG's
   server package ships `/etc/pam.d/postgresql` (two high "PAM line added"). The PAM modules
   themselves were verified as Rocky's own (low), as #189 does.
2. **One new account counts several times.** `account.changes` (snapshot, medium) counts beside
   `account.log_changes`; the "install nearby" rule lowers only the log finding (`appsvc`: log
   low, snapshot medium). The new home's three `/etc/skel` files are three more mediums.
3. **Notice can't reach Low.** Windows cover reboots and package groups only, and a rule names
   one check: the deploy user alone took five rules (account, log, key, sudo, home). Seven were
   used on each; both still read Critical with them.
4. **On Rocky, account changes from before the baseline count again after the reboot** (scanner,
   proofuser, ops, and the package accounts apache, nginx, postfix); Ubuntu marks the same ones
   "before the baseline". `account.log_changes` matches a line to the baseline's by its source,
   type, time and text; a likely cause is Rocky's journal not surviving the reboot, so the line
   is read from another source afterwards. To confirm: it would affect every Rocky server after
   any reboot.
5. **A reboot changes state that isn't the deploy's**: on Ubuntu, the `ip raw` `PREROUTING`
   chain removed (medium); on Rocky, `/etc/resolv.conf` rewritten (medium) and firewalld's rules
   regenerated.

**Second run (2026-11-28, John), after #249:** all three judgements ran on both; the patch step
again moved 51 (Ubuntu) and 178 (Rocky) packages. The golden cases `deploy-ubuntu24.04` and
`deploy-rocky9` are in `tests/golden` (with their expected results, the test pack's, and the
advisor's requests).

| | Ubuntu 24.04 | Rocky 9 |
|---|---|---|
| Without notice | Critical; 1 medium-or-stronger contributor not the deploy's | Critical; 10 not the deploy's |
| With notice | Critical (99.93%); 7 rules used | Critical; 7 rules used |
| After the new baseline | **Low (2%), nothing of the deploy's counting: passes** | **Low (2%): passes** |

- The audit-rules finding is gone: the first run's was the proof's doing, as thought.
- Ubuntu's one contributor that isn't the deploy's: the `ip raw` table's `PREROUTING` chain removed
  at the reboot (medium; point 5 above).
- Rocky's ten: the files the upgrade rewrote (#250), PGDG's `/etc/pam.d/postgresql`, and
  `/etc/resolv.conf` rewritten at the reboot.
- **Point 4 is confirmed.** On Rocky the setup's account changes from before the baseline
  (scanner, proofuser, ops, apache, nginx, postfix) counted again in the check after the reboot,
  and not in the check after the new baseline, with no reboot between. Ubuntu marks them "before
  the baseline" both times.
- What still counts **with notice**, beyond what the window and the seven rules hid: on both, the
  service account's snapshot finding (`appsvc`, medium, though its log finding is low), the
  `postgres` account (a new account's snapshot finding is medium, and its log finding stays
  medium because it has a login shell), `/opt/app/backup.sh` (`files.unowned`,
  medium), the firewall files and rules (medium), and the PostgreSQL package's own start-up
  files (`/etc/apt/apt.conf.d/02autoremove-postgresql`, `/etc/init.d/postgresql`,
  `/etc/ld.so.conf.d/postgresql-pgdg-libs.conf`, medium); on Rocky, #250's and PGDG's key.

DD.2 is done: the deploy day's findings are pinned in CI by the two golden cases.

### DD.3 The safety test

An offline test: the detection golden cases under the deploy notice, as in "What counts as
passing". It runs in CI. Its own PR, now that DD.2's golden cases are in.

**DD.3 as built** (2026-11-28): `test_the_deploy_notice_hides_no_attack` in
`tests/test_deploy_day_proof.py`, for both detection cases. The notice is
`deploy-whitelist.yaml` as the global layer, its one-off window from the baseline's collection
to the compromised one's (with the proof's ten-minute margin), so it covers every attack. With
the notice, the test requires that its rules hide no finding at all and that no finding loses
its band except where the window explains it (a package group, a reboot); then that every one
of the 30 behaviours is still found for each of root's new keys, both chains complete, the
server reads High or Critical, and the window did take effect on some finding. The first
check is the strong one: a behaviour seen by several findings would still count as found with
one of them hidden. Fourteen planted notice rules (on each system: the new account's key, its
creation record, its sudo rule, each of root's two new keys, a broad `logs.stopped` rule, and
`nmap`) all fail it.

Writing it showed the detection proof's "a new authorized key for root" was satisfied on Rocky
by the same key reported for `operator` (whose home is `/root` on the RHEL family); the
expectation now requires root's own finding.

### DD.4 Fixes

Only what DD.2's numbers call for, one PR each, each with its reason under "Tuning" in
`docs/scoring.md` and a proof re-run before merge. Possible directions, to be chosen once the
numbers are in, not before:

- **Windows covering more than reboots and packages**, such as repository files, units and
  listeners added inside the window. This needs care: a window is the time an attacker would pick
  if they knew it.
- **The chain inside a window.** It could stay as it is, or need its login step outside the window.
  The safety test has to hold either way.
- **A finding band that calibration shows is wrong**, through an `OVERRIDES` entry, the first one.
- **Report wording**, if the deploy's findings are right but hard to read as a deploy.

**DD.4 as built so far (2026-11-29):**

- **#250** (the Rocky upgrade's rewritten files): done, #264–#270.
- **Point 4** (Rocky's old account changes counting again after a reboot): fixed by #255.
- **Point 5, Ubuntu's `ip raw` chain** (John, 2026-11-29: low): an nftables base chain (one
  with a hook), or a table of only such chains, with no rule in it and accepting every packet at
  the baseline and now, added or removed, is its own low finding (`empty_chain`): it lets no
  traffic through and blocks none. A drop policy, a rule, a set, another program's chain, or a
  chain without a hook keeps today's medium. (Going to an empty chain without a hook ends the
  caller's rules there, so its coming is not without effect: #273's review.) On the golden
  cases, Ubuntu's raw table moves to it; Rocky's firewalld findings are unchanged.
- **Point 5, Rocky's `/etc/resolv.conf`** (John, 2026-11-29: keep the directives): the snapshot
  keeps its settings in order, as glibc reads them (a `resolver` section, version 23), and a
  rewrite that leaves them as they were, both read whole, is no change; a change of its servers,
  their order, its search domains, its mode or owner stays medium. The next proof run shows what
  Rocky's rewrite changes (the golden case is from before).

- **Point 2, one new account counted several times** (John, 2026-11-29: the home's copies of
  `/etc/skel` are part of making the account): a new account's start-up file, in the home of an
  account added since the baseline, owned by it, in a home whose start-up files are all new (not
  root's), the same bytes as `/etc/skel`'s at its place, with `/etc/skel`'s unchanged since the
  baseline and no one else able to write it, counts into one low finding (`skel_copy`). (#275's
  review: without the account and home conditions, a stock `.bash_profile` added to an existing
  home, which bash reads before a hardened `.profile`, would have read low.) On the golden cases
  the `deploy` user's three mediums become one low; the account's own two findings are as they
  were.
- **Home bin folders** (John, 2026-11-29: three tiers): #276 and #280.
- **The notice's rule count** (John, 2026-11-29: an expected new account): a notice can name
  an account it is about to make (`accounts:` in a layer). It covers only that account's
  creation, in the snapshot and the logs, and its home's `/etc/skel` copies; its key and its
  sudo rule keep rules of their own. On the golden cases the notice uses five rules on both
  images (seven before).
- **Windows covering more** (John, 2026-11-29: a window that covers more, then its mediums and
  lows informational): a one-off window of at most a day in the host's own file, holding the
  whole stretch a medium or low compromise finding comes from (the previous collection, or the
  baseline's, to this one; vouched log times), makes it informational, marked. Highs, the
  strongest kinds, pack-weighted findings, the clock check and chains are untouched (a step
  the window lowered still counts for a chain). With notice on the golden cases: Ubuntu Low
  (7.5%, two rules used), Rocky High (73%) from the PGDG package's PAM file alone. This
  answers "the chain inside a window": the chain stays as it is.
- **Rocky's PGDG PAM file** (John, 2026-11-29: option A): a new `/etc/pam.d` file whose every
  line only includes one of the system's own stacks is one medium (`include_only`), not a high
  per line; inside the deploy window it is informational. With notice on the golden cases:
  Ubuntu Low (7.5%), Rocky Low (6.4%), two rules used each; the detection cases stay Critical.

### DD.5 Calibration

`calibrate.py` runs the deploy proof as well and writes a third table into `docs/scoring.md`
(image, the three scores, findings by band), so every later calibration covers a deploy day.

Built (2026-11-29): the deploy proof records each score's compromise findings by band, and
`calibrate.py` runs it after the other two, writes its table (the three scores with their
findings, and the notice rules used) and fails the run when a deploy fails its proof.

## Decisions

1. **What may a deploy without notice score?** DECIDED (John, 2026-11-26), as recommended: anything, High and Critical included,
   as long as the report's top contributors are the deploy's own steps, so a person can tell within
   a minute that it was the deploy. A new user given sudo who then logs in, with nobody saying it
   was planned, is what a break-in looks like, and a tool that reads it as Low would miss the real
   one. The alternative is to require Elevated or lower, which would mean weakening the chain or
   the sudo rule finding.
2. **How much notice is reasonable?** DECIDED (John, 2026-11-26), as recommended: one window and at most five narrow rules (see
   "What counts as passing"). If DD.2 needs more, that is a finding about the tool, to fix in DD.4,
   and a reason not to raise the limit.
3. **A second deploy shape.** DECIDED (John, 2026-11-26), as recommended: not now. A container deploy (Docker, new images, a
   published port) is the other common shape, and `container.new` already treats a new tag as a
   deploy. Add it after DD.5 if the first shape turns up problems.
