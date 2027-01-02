# Scoring

Each analysis turns its findings into a **probability that the host is
compromised**, with a band: *Low*, *Elevated*, *High* or *Critical*
(DESIGN.md §11). The number is an estimate, not a measurement: read it
with the coverage beside it, since a host with no logs can't produce the
findings that would raise it. The code is `checker/scoring.py`; its tables
are the only place the weights live.

## The model

Every compromise-indicator finding has a **likelihood ratio**: how much
more likely it is on a compromised host than on a clean one. They combine
in log-odds, starting from a prior:

```
log-odds = log-odds(prior) + Σ contributions
probability = 1 / (1 + e^-log-odds)
```

A finding's contribution is the logarithm of its ratio, adjusted by the
rules below.

| Band | Likelihood ratio | Examples |
|---|---|---|
| critical | 100 | a second UID 0 account; `/etc/ld.so.preload` set; a hidden process; a module hiding from the module list; `ps`, `sshd` or libpam differing from its package |
| high | 20 | a new key for root; a web shell; a shell on a network socket; a new sudo rule |
| medium | 4 | a direct root login; a login from a new address; a new cron job |
| low | 1.5 | an unexplained reboot; a backdated file |
| info | 1 | an operator's reboot; `su` use (they don't count) |

`OVERRIDES` in `checker/scoring.py` can give one check, or one variant of
it, its own ratio where calibration shows its band misjudges it. There are
none: Phase 2's calibration (plan 2.10) needed none, since fixing the checks
themselves (below) put every clean image in Low. Any later one gets its
reason recorded here.

A threat pack's detections (plan 4.5) carry their own ratio, which comes
before the band's: a pack's own rule up to 20 (the high band's), and a
core check's finding the pack names, while its detection counts, raised
to the pack's ratio up to 100 (the critical band's), at most one band
above its own (low to medium's 4, medium to high's 20, high to
critical's 100), and never lowered.
Each such finding records the ratio (`likelihood_ratio`), and a raised one
the pack (`raised_by_pack`); a raised finding never weighs less than its
check's own ratio (band or override) at the time it is scored. All of the
packs' own detections are one check, `pack.detection`, so together they
add at most a doubling beyond the strongest, and they never join a group:
a pack's finding naming several paths mustn't merge core findings about
them and cut them.

## Rules

- **Only compromise indicators count.** Hygiene and exposure findings get
  their own rating, the highest band among them with their counts, and
  never move the probability (DESIGN.md §2 principle 9).
- **One thing seen by several checks counts once, plus a little.**
  Findings that name the same file (`path:`) or process (`pid:`), directly
  or through each other, form a group. The group counts its strongest
  finding in full and adds at most a doubling (log 2) for the rest. A
  set-user-ID shell in `/tmp` is both `files.scratch` and
  `files.privileged`, and is one behaviour. Shared accounts and program
  names don't group: a new key for root and a direct root login are two
  pieces of evidence. Among equally strong members, the group is led by
  the one whose check has the fewest other findings, so a second,
  separate file that check caught still counts in full.
- **Volume isn't evidence.** All of one check's findings together add at
  most a doubling beyond its strongest, so fifty logins from new addresses
  weigh twice one, not fifty times. This applies to each group's lead;
  the rest of a group is capped by the group alone.
- **Weak findings together add at most a tripling.** After the group and
  family caps, every finding whose ratio is no higher than the low band's
  (1.5) adds, with the rest of them, at most log 3, scaled down evenly. On a
  server people work on, some weak findings are close to certain (a
  mistyped sudo password, a login at an odd hour, a busy interface), so
  several from different checks say far less than their product. Lows alone
  can't take a host out of Low (from 2%, at most 5.8%), but they still add
  to anything stronger: a medium and some lows give about 20%, a high and
  some lows about 55%. That holds while the prior is under about 3.6%; from
  a higher one, as a host's own prior or a threat pack's raise may set it,
  lows alone can still reach Elevated. A finding a threat pack raised above
  the low band's ratio isn't weak, nor is a low in a group a stronger
  finding leads (the group cap already holds it), and chains keep their
  bonus. The contributors mark a finding cut only by this ceiling `weak`.
- **Order never matters.** Ties are broken by what findings say, never by
  where they are in the list, so the same findings always give the same
  score. The contributors' table marks a finding "capped" only when a cap
  cut it.
- **Uncertain findings count half** their log ratio: the section they
  come from wasn't fully collected on one side, or the files they are about
  lie under a mount that is a high finding itself (`files.covered`), new
  or different since the baseline, so they can't be compared with it.
- **Suppressed findings don't count** (whitelists, plan 2.2), and are
  kept with the rule that suppressed them.
- **Every analysis counts the state it finds.** A change stays a finding
  until a new baseline is accepted, and counts each time; the report marks
  which findings are new.

## Chains

Findings that together tell an attack's story earn a bonus on top of what
each counts alone (DESIGN.md §11.3; `CHAINS` in `checker/correlate.py`,
data like the ratios):

| Chain | Steps, for one account | Within | Bonus |
|---|---|---|---|
| `new-account-escalated-used` | a *new* account or key → a sudo rule, privileged group or group membership for it → a login by it | 7 days | ×5 |
| `guessed-then-entrenched` | a login after repeated failures → a new key, sudo rule or privileged group for it | 24 hours | ×5 |
| `web-shell-used` | a script new since the baseline answering requests (`web.new_script_hit`, its account the file's owner) → that web account starting a shell or tool (`web.worker_child`), in order: from the script's first answered request to an hour after its last | 1 hour, ordered | ×5 |
| `data-gathered-sent` | a large archive in a scratch place, owned by the account (`net.transfer` `archive`, timed by when it last changed) and a transfer tool it runs talking to a public address (`net.transfer` `tool`, from its start until the collection), in either order | 24 hours | ×5 |

- Each chain counts **once**, however many accounts complete it.
- Only findings the score counts are steps: compromise indicators, not
  suppressed (a whitelisted step is explained), not informational (a
  maintenance window may have made them so).
- Each step is a different finding, citing different log lines: one
  `usermod -aG sudo alice` is not both "a new account" and "privilege".
  Adding an existing user to a privileged group isn't a new account, so
  ordinary onboarding of an existing user doesn't complete the first chain.
- A step from the logs must fall within the chain's time of its first
  step (before or after it); one with a span, such as a tool still running
  at the collection, counts when any of the span does. Each finding that
  could be the first step is tried in turn, up to 20 for an account: the
  first listed, then the newest. A step with no time counts only as state
  new since the previous bundle, so a transfer tool whose start isn't known
  completes no chain. The login must come after the first timed step; when every earlier step is about state (a snapshot change,
  which has no time, and counts only if new since the previous bundle),
  the login must come after the previous bundle. With no previous bundle,
  such a chain can't be told and isn't counted.
- The tool's own account (the one its current session logged in as)
  never completes a chain with a login step: its earlier visits' logins
  are in the logs. A chain of findings alone, such as
  `data-gathered-sent`, counts for it as for any other account: the
  tool's own processes are never findings, and when it signs in as root,
  root is the account data would be taken with.
- A backup job that writes its archive to a scratch place and sends it
  with `rsync` or `scp` completes `data-gathered-sent`. Whitelist the job's
  archive path.
- A new administrator account that is created, given sudo and used is
  exactly what the first chain describes. Where that is routine (a
  provisioner), whitelist one of its steps for that account.
- The bonus shows in the contributors as its own line (`chain:<id>`),
  with the findings that made it listed under it in the report; the
  assessment records each chain's findings and events.

Not chains yet, though their checks exist: a program in a scratch place, then
an outbound connection; anything high, then logging stopped or history
wiped. Each would need its own proof before it is added.

## The prior

The prior is the probability of compromise before any evidence: 2% by
default (DESIGN.md §11.2). Set it in `config.yaml` as `prior:`, per host
group in `group_priors:` (`{web: 0.05}`), or per host with
`checker hosts add --prior`. A host's own wins over its group's, which
wins over the configuration's. The assessment records the prior and where
it came from. Threat packs raise it for hosts exposed during an exploitation
window ([packs](packs.md)).

## Bands

| Probability | Band |
|---|---|
| below 10% | Low |
| 10% to 50% | Elevated |
| 50% to 90% | High |
| 90% and above | Critical |

From the default 2% prior: one high finding gives 29% (Elevated); one
critical, 67% (High); two highs from different checks, about different
things, 89% (High); a high and a critical, 98% (Critical). Two highs from
one check give 45% (Elevated): the family cap counts the second as a
doubling. Any number of lows from different checks give at most 5.8%
(Low): together they add at most a tripling. Percentages are shown rounded down, so the number shown is never
across a band's edge from its band (0.4999 is 49%, Elevated), and priors
under 1% keep a decimal. DESIGN.md §11.3's worked example: one ratio-20 finding gives
29%, and adding a ratio-5 finding gives 67%.

## What is stored

Assessments from 2.1 on (format 2) hold the prior and its source, the
log-odds, the probability and band, each finding's ratio and contribution,
the contributors (largest first, with their share and any cap), and the
hygiene and exposure rating. The scoring version is among the assessment's
versions; an older assessment is analysed again when the report needs it,
or when the host's prior has changed since. The index's encrypted summary
gains the probability and band.

## Golden reports

`tests/golden/` holds real analyses from throwaway servers: for each of
Ubuntu 24.04, Rocky Linux 9, Arch and Omarchy, a fresh server (`fresh-*`,
its own baseline) and the same server after the detection proof's scripted
compromises (`detection-*`), and for Ubuntu 24.04 and Rocky Linux 9 a server
after a deploy (`deploy-*`). Each case is what `analyze` reads for one bundle (its
events and snapshot, the previous bundle's and the baseline's snapshots,
earlier bundles' events), gzipped JSON, beside its expected assessment
(`*.expected.json`: findings, which checks ran, the score). Each is also
analysed with a made-up threat pack, `test-pack.yaml`
(`*.pack.expected.json`), and the case the AI advisor would be sent is kept
too (`*.advisor-*.json`).

CI analyses every case through the same `evaluate` that `analyze` uses and
fails on any difference. After a deliberate change to the checks, the
ratios or the whitelists, run `python scripts/update_golden.py`: it
rewrites the expectations and prints each case's probability before and
after, and the findings added or gone. Commit those with the change, so
the review shows what moved.

New cases come from `tests/integration/detection_proof.py --golden
tests/golden`, which picks the bundles and their baseline the way
`analyze` does. The repository is public, so before a case is written
every public IPv4 and IPv6 address in it, wherever and however it is
written (log text, `address:port`, IPv4-mapped, any case, reverse-DNS
dashes), is replaced by a documentation address (203.0.113.x,
2001:db8::x), consistently; a version number that happens to parse as a
public address is replaced too. The export then fails if any public
address survives, or if the controller's or the server's address survives
in any form it knows (also `/proc/net` hex), and fails if the replacement
changed what the checks find (a check that tells public addresses from
others), so a case stays faithful to the real analysis.

Cases hold parsed events and snapshots: they pin the checks and the
scoring, not the parsers or the collector.

## Calibration

The ratios are expert estimates. Plan 2.10 tunes them against fresh
servers of all nine systems (false alarms) and the detection proof's
compromised servers (detections), and records the results here.
`tests/integration/calibrate.py` runs three proofs (on throwaway servers,
with John's approval). It judges done-means 2 (every clean image Low, with
the proof's whitelist and the `base` profile) and 3 (every behaviour and
chain found at its band), and the deploy day (each deploy passes its
proof without notice, with the operator's notice and after a new baseline,
`plans/deploy-day-plan-2026-11-26.md`). It writes the tables below with
`--write-docs`.

The deploy table shows each image's three scores, each with the compromise
findings it leaves by band, and how many of the notice's rules hid a finding
that would otherwise have counted. What passes (the plan's Decisions 1 and 2):
without notice, any band, High and Critical included, as long as what drives it
is the deploy's own steps; with the notice, Low, using at most five rules; after
a new baseline, Low. A deploy that fails, or whose run is inconclusive, is
listed as a `FAIL:` line under the tables.

### Tuning (2.10)

Each change, with the reason the results gave for it:

- **A mount over a system folder is a finding, and weakens only what it covers** (John, 2026-12-31;
  `CHECKS_VERSION` 72). A mounted folder counted as a part of the search left out, which made every
  finding of its section count for half. So one mount over such a folder weakened the whole report,
  and nothing named it. Now the mount is a finding itself (`files.covered`): high when new since the
  baseline, medium at a first analysis, critical over the kernel's own lists, and low for a disk
  added since the baseline where servers do have one, such as `/usr/local`, or one set to connect
  only when it's used. Only findings about files under it count for half, and only where the mount
  is a high finding. Under a new disk they count in full, as the low finding adds less than that
  would take away. A mount that the search saw and the kernel's list doesn't show is high too
  (John, 2027-01-01). On the eight systems tried, with Docker on Ubuntu and Podman on Rocky, nothing
  ordinary gives one.
- **Lines deleted from the package history are high, and the whole of it gone is medium** (John,
  2027-01-01; `CHECKS_VERSION` 72). Root can delete the line for a fix, and the server then looks
  exposed for less time. The lines earlier checks stored are put back before the exposure is worked
  out. Where no check's history covers some time in between, a fix is dated "at the latest". A line
  counts as there only if it says the same: the change, the version and the one it replaced. Checks
  from before the baseline count only if they share a line with it, so a server made anew under the
  same name isn't dated by the one before it.
  Rotation never takes a line from among others. Someone freeing space may delete the whole record, or
  empty every log and leave the rotated copies: all the lines of one file gone at once are medium
  too.
- **A boot loader or kernel that differs from its package is high** (John, 2027-01-01;
  `CHECKS_VERSION` 72), and the file it is copied from. It was low, as any file outside the program
  folders, though it runs before everything else. That others can read one is no more than before. An update changes the package's record with it. On AlmaLinux 9 and 10 a replaced
  boot loader was low, where Ubuntu's, which no package owns, was high.
- **The same lines in another order count as an added one does** (John, 2026-12-31; `CHECKS_VERSION`
  72): high in sudoers and PAM's files, and as strong as the setting in sshd's configuration. What
  applies depends on the order there, so the same lines can give an account more rights. An order
  that changes nothing gives no finding.
- **Three more places where something can start by itself** (John, 2027-01-01; `CHECKS_VERSION` 72).
  Units in memory for a signed-in account count as other systemd files do (medium when new). A folder
  that systemd was told to load services from is high when new, and medium when nothing tells whether
  it was there before: none of the systems tried has one. A start-up program that isn't a package's
  is high where all were at the baseline. It is medium where servers build their own, as an
  administrator can do that by hand, and low after an update that builds them again.
- **A fix older than the package history is dated to its start** (John, 2026-12-31; `CHECKS_VERSION`
  71; issue #555). If the first change the history has of a package replaced a fixed version, the
  fix was dated to that change, as an exact time. On ordinary servers that is a routine update,
  often weeks later, so the exposure and the estimate came out too high. The start is used only if
  nothing shows that the history lacks lines. If something does, a package that is gone now, and was
  fixed already at its first change, counts until that change; it counted only after a release
  upgrade. Of 20,000 simulated Ubuntu servers with known dates and whole logs, the days counted that
  shouldn't be went from 2,090 to 435. With a stretch of one to 21 days missing from the logs, no
  more dates came out too early than before. Each server had up to two of a pack's packages and six
  others, changed at random times over two months, four in ten had a release upgrade, and its logs
  started at a random time.
- **A fix keeps its date through an upgrade from 9 to 10 on the RHEL family** (John, 2026-12-31;
  `CHECKS_VERSION` 70; issue #553), as on Ubuntu since `CHECKS_VERSION` 62. An AlmaLinux 9 server
  upgraded with ELevate had nothing of it in dnf's history, so a fix from before it was dated to
  the upgrade. An exposure can come out longer too: a package fixed and then removed now counts, and
  so does a vulnerable one that went with no line in dnf's history, or that was left from 9 and the
  pack doesn't name for 10.
- **A vulnerable package an Ubuntu release upgrade left behind counts as exposed** (John, 2026-12-30;
  `CHECKS_VERSION` 65; issue #554). On 26.04, a `php8.3-fpm` still there from 24.04 read as not
  affected when a pack named it for 24.04 only, though nothing fixes it any more. It now can't be
  judged, which counts as exposed, until it is removed.
- **A process with something mounted over its folder in `/proc` is critical** (John, 2026-12-30;
  `CHECKS_VERSION` 64), as other hidden processes are. It takes root, attackers are known to do
  it, and no ordinary software is known to.
- **Repository files their distribution's own update changed are one low finding, in place of a
  medium for each** (John, 2026-12-26; `CHECKS_VERSION` 59). Rocky's `rocky-repos` 9.9-1.1
  changed five `.repo` files, and the calibration's deploy day showed five mediums, though each
  file was exactly the signed package's. They're now held to the signed package as config files
  are (#250), before the update and after it. Any file that doesn't match keeps its medium, and
  so does every signing key.
- **A fix keeps its date through an Ubuntu release upgrade** (John, 2026-12-29;
  `CHECKS_VERSION` 62; `plans/release-upgrade-exposure-plan-2026-12-29.md`). A server moved from
  24.04 to 26.04 read 37%: three threats fixed within days in October counted as open for 43 to
  71 days, which took the prior from 2.4% to 16.9%. Its earlier packages were judged by 26.04's
  entries, and PHP, taken off for the upgrade and put back, was dated to the day it came back.
  With both put right it should read about 7%, worked out from the formula. An exposure can come out longer too: a
  vulnerable package the upgrade took away, which the new release's entries don't name, now counts.
- **An audit log that ended before the server's first start is low, in place of high** (John,
  2026-12-27; `CHECKS_VERSION` 61). A new AlmaLinux 9 server made from AlmaLinux's own cloud
  image read 38%: the image comes with the audit log of its making, which ends with a stop. It
  reads 4.4% now. `docs/checks.md` says what has to agree; any other stop stays high.
- **A package's folder with the mode its own service gives it is no longer a finding** (John,
  2026-12-26; `CHECKS_VERSION` 60). A clean AlmaLinux 10 server read 7.5%, against 2.0% for the
  other RHEL images, from one medium: `fwupd`'s package ships `/var/lib/fwupd` closed, and its
  own service opens it for reading at each start. `docs/checks.md` says what keeps the medium.
- **A network configuration file whose dates alone changed is no longer a finding** (2026-12-26;
  `CHECKS_VERSION` 59). The same deploy day showed a medium for `/etc/nsswitch.conf`, which the
  update had left with the same content, owner and mode. The repository and start-up checks
  already pass over such a file. Only a file read whole with nothing masked counts as the same.
- **A package file only the group `root` may now write is low, in place of medium** (John,
  2026-12-26; `CHECKS_VERSION` 58). Linode's Arch image ships `/etc` and `/var/cache/pacman`
  so, and those two mediums made a clean Arch server Elevated (19.7%). With `root` alone in
  that group nobody gained any access. With the low rating the same server reads 5.8%, Low.
  What keeps the medium is in `docs/checks.md`.
- **Weak findings together add at most log 3**
  (`plans/first-check-scoring-plan-2026-12-20.md`, John 2026-12-20; `SCORING_VERSION` 8). A
  production web server's first check, with its false alarms fixed, still read Elevated: the
  case built like it (`tests/test_first_check_shape.py`) was 11.5% from four ordinary lows of
  four checks (an earlier setup attempt's removal, two mistyped sudo passwords, two odd-hour
  logins, a busy eth0), with the prior raised to 2.5% by three short, patched exposures. With
  the ceiling it reads 7.2%, Low. On the golden cases, the detection and deploy cases lose
  between 1 and 2.7 in log-odds (Omarchy's 0.97) and stay Critical; the fresh cases don't move.

- **A one-off window over the work between two collections makes its mediums and lows
  informational** (DD.4, John 2026-11-29; `docs/whitelists.md`). A deploy touches about eight
  checks, and each check's lows count on their own: on the golden deploy cases the notice
  still read Critical with every medium lowered one band. With the work's mediums and lows
  informational, Ubuntu 24.04 reads Low (7.5%); the detection cases under the same notice stay
  Critical, both chains found, carried by their highs.

- **fail2ban's nftables table missing after a reboot, before its first ban, is informational**
  (`net.config`'s `f2b_after_reboot`; John 2026-11-30). fail2ban makes the table at its first
  ban, so after every reboot it was missing until something was banned, and a baseline taken
  with it present read the absence as "Firewall rules removed" (medium). On a clean Ubuntu
  24.04 server after an operator's reboot that one finding moved the host from Elevated to
  High. Only a reboot explains it, never a restart of fail2ban, and only when fail2ban's own
  log shows no ban since it came back: anything else stays medium (`docs/checks.md`).
- **A rule in fail2ban's chain that fail2ban doesn't write is a medium** (`net.f2b_chain_rule`;
  John 2026-11-30). fail2ban's chains were summarised, not compared, so a rule added in one
  (an `ACCEPT` in the chain `INPUT` jumps to, with Ubuntu's default iptables ban action) let
  traffic past the rest of `INPUT` unseen. fail2ban's own rules only reject, drop, return, log,
  or jump or go to another of its chains, so anything else there is reported whenever it is
  there, a baseline's included. Its chains' settings (hook, priority, policy), and the rule its
  nftables action writes in its own table, are compared too, so a chain moved off its hook, or
  that rule deleted, or a jail's ports changed, reads as a firewall change (`net.config`,
  medium).

- **Accounts a package creates are low, not medium** (`account.log_changes`).
  Installing Postfix, nginx or PHP-FPM creates accounts and groups and adds
  them to groups; on clean servers these were the largest contributors
  (Ubuntu 14%, Rocky 20%). An account logged within 15 minutes of a
  package's install (the snapshot's install times), with a system UID, no
  login shell as logged and as it is now, made with no terminal
  (`useradd`'s `from=none`), and such an account's group memberships, are
  now low. "No terminal" alone proves nothing (any script has none, a web
  shell's too): the install nearby is the evidence. A login shell, a
  terminal, a person's UID, UID 0, or no install nearby keep them medium
  (packages make the web accounts too: `nginx`, `apache` on RHEL; a web
  account joining a group is never lowered), and a root or root-equivalent group (now also
  `libvirt`, `incus-admin`, `kmem`) keeps a membership high.
- **`(sd-pam)` is judged by what PID 1 loaded** (`process.injected`). It is
  forked from PID 1's child before that becomes the user manager, so it
  holds the libraries PID 1 loaded at boot; an update replacing one made it
  look like code from a deleted file (high on Ubuntu 22.04). It is now the
  replaced-library hygiene finding, as the rest of the system is.
- **PHP-FPM's JIT buffer is information** (`process.injected`, the
  `shared` kind). `opcache.jit=off` still makes the buffer, executable
  `/dev/zero` memory, so a production web server's first check came back
  Critical on it. It is information only for the system's PHP-FPM, when
  its own settings make the buffer and FFI is closed to scripts; the
  `base` profile's rule for it is gone, since a rule can't tell it from
  code a script maps through FFI.
- **Scripts in a Composer package are information** (`files.backdated`).
  Composer unpacks a package's files with the package's own dates, so a
  PHP application's `vendor/*/*/bin` scripts looked backdated on every
  server running one. Only under a package's own folder, in an
  application with `vendor/autoload.php`, and changed no later than
  Composer last wrote `autoload.php` or its record of the packages,
  `vendor/composer/installed.php`.
- **The account this tool's setup made is information at the first check**
  (`account.log_changes`). The guided setup's `useradd`, minutes before a
  server's first check, was a medium finding there. Only an account the
  setup made (the server's account setting is "new"), its last creation
  within a day before that check, as it is now and with no root-equivalent
  primary group, and its own group created with it; anything else counts.
- **A key log copied and then emptied in place is low** (`logs.cleared`):
  smaller, the same file, with an uncompressed copy at least as large made
  since the previous check. Rotation by `copytruncate` and someone clearing
  the log look the same. It wasn't reported before; at medium, a server that
  rotates `auth.log` this way would go to Elevated after each rotation. A
  replaced or deleted one stays high, since rotation renames the old log
  then (John, 2026-12-22).
- **The `base` profile applies to every host** unless `base_profile` is
  off. Only a whitelist file named it before, so a server added in the
  web interface never had it.
- **The `base` profile** suppresses firewalld's libffi closures (on the
  RHEL family; the `libffi` kind only, firewalld only, on the system's
  Python) and AlmaLinux 10's `/boot/efi` modes. A profile named in several
  layers applies once.
- Four medium findings from different checks still take a 2% prior to
  about 72%: kept, since four unrelated medium signs on one host are worth
  a look; the fixes above stop clean servers producing them.

<!-- calibration:start -->
Calibration of 2026-12-27. The compromised servers, the deploy day and the clean Arch server ran
on Linode (tests/integration/calibrate.py), before that day's last fixes for clean servers. The
other clean servers ran the same proof (tests/integration/readonly_proof.py) on our own virtual
machines, with the code prepared for 0.3.12: the internet connection failed during their run on
Linode. Those machines came from each distribution's cloud image, with the firewall and audit
packages Linode's images have; Omarchy's was set up on Arch's image.

| Clean image | Probability | Band | Compromise findings by band |
|---|---|---|---|
| alma10 | 4.4% | Low | 11 info, 2 low |
| alma9 | 4.4% | Low | 11 info, 2 low |
| arch | 4.4% | Low | 3 info, 2 low |
| omarchy | 2.0% | Low | 14 info |
| rocky10 | 4.4% | Low | 11 info, 2 low |
| rocky9 | 4.4% | Low | 11 info, 2 low |
| ubuntu22.04 | 2.0% | Low | 10 info |
| ubuntu24.04 | 2.0% | Low | 7 info |
| ubuntu26.04 | 2.0% | Low | 7 info |

| Compromised image | Probability | Band | Behaviours and chains |
|---|---|---|---|
| arch | 100.0% | Critical | 34 found, 0 missed |
| omarchy | 100.0% | Critical | 34 found, 0 missed |
| rocky9 | 100.0% | Critical | 35 found, 0 missed |
| ubuntu24.04 | 100.0% | Critical | 35 found, 0 missed |

| Deploy image | Without notice | With notice | After a new baseline | Rules used |
|---|---|---|---|---|
| rocky9 | Critical (100.0%); left: 2 high, 23 medium, 28 low, 12 info | Low (5.8%); left: 3 low, 53 info | Low (2.0%); left: 16 info | 2 |
| ubuntu24.04 | Critical (100.0%); left: 2 high, 21 medium, 20 low, 10 info | Low (7.5%); left: 1 medium, 43 info | Low (2.0%); left: 15 info | 2 |
<!-- calibration:end -->
