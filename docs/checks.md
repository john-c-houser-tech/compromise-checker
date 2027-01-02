# Checks

`checker analyze HOST` (or `--all`) runs every check below on a host's latest
bundle (or `--bundle ID`) and lists the findings, most serious first, with
what the collection couldn't see. Each analysis is stored as an encrypted
**assessment**. Checks read the bundle's [events](events.md) and
[snapshot](snapshots.md), and the snapshot's changes since the host's
baseline; the tool's own session is never a finding.

## Findings

Each finding has:

- **check**: the check's id, such as `account.uid0`.
- **title** and a one-line **summary**: what was seen, who, where.
- **category**: a *compromise indicator*, *exposure* or *hygiene*. Hygiene
  is not compromise (DESIGN.md §2 principle 9): an unattributed key is a
  risk, not evidence that someone got in.
- **band**: `critical`, `high`, `medium`, `low` or `info`. `critical` is
  for the strongest signs (DESIGN.md §11.1's critical examples), `high` for
  DESIGN.md §8's ★ checks. Each band has a likelihood ratio, and the
  findings' ratios make the host's score ([scoring](scoring.md)).
- **variant**: which of a check's kinds of finding this is, where they
  weigh differently or mean different things, declared by the check; used
  by scoring's per-check overrides, by whitelist rules and to pick a
  finding's ATT&CK techniques. For example: `ssh.login` (`root_login`,
  `new_address`), `system.reboot` (`unclean`, `operator`, `power_button`,
  `planned`, `unexplained`), `kernel.taint` (`unexplained`, `unloaded`),
  `account.password` (`su`, `su_failed`, `password_changed`,
  `sudo_failed`, `sudo_denied`), `process.executable` (`memory`,
  `scratch`, `deleted`, `replaced`, `kernel_thread`), and
  `persistence.changes`' added and changed files by kind (`cron`, `at`,
  `systemd`, `startup`, `loader`, `hooks`), `kernel.taint`'s `flags`
  (no module's among them), `files.privileged`'s `device`, `files.web`
  (`new_script`, `changed_script`, `program`, `upload_script`,
  `double_extension`, `link`, `outside`, `secrets`), `package.changed`
  (`program`, `file`, `privilege`, `permissions`, `mode`, `lists`,
  `config`), `sshd.config` (`keys`, `authentication`, `forwarding`,
  `other`), `persistence.start_programs` (`program`, `own`, `updated`,
  `settings`) and `persistence.homes` (`unit`, `autostart`, `linger`,
  `home_bin_shadow`).
- **suppressed_by**: set when a whitelist rule matched: the rule, its
  layer and file, its reason and owner ([whitelists](whitelists.md)).
- **entities**: what it involves (`account:eve`, `address:203.0.113.9`,
  `path:…`, `module:…`, `program:…`, `boot:…`).
- **evidence**: the events (by their index in the stored events), snapshot
  items (`[section, key]`), changes (`[baseline, section, key, how]`) and
  processes (`{"live": ["processes", pid]}`) that show it.
- **first_seen**, **last_seen**: from its events, on the corrected clock.
- **new**: for a change, it changed since the previous bundle, not only
  since the baseline (a change stays a finding on every analysis until an
  operator accepts a new baseline; if the previous bundle didn't collect
  that section, it counts as new). For a finding from the logs, its latest
  event came after the previous bundle was collected: older log lines,
  still within the logs' reach, were in an earlier analysis already.
- **uncertain**: why it may be wrong. Usually its snapshot section wasn't
  fully collected on one side.
- **attack**: the [MITRE ATT&CK](https://attack.mitre.org/) techniques it
  is evidence of, as below.

Informational findings (reboots by an operator, `su` use, password
changes) are left out of the listing unless `--info` is given; they are
kept in the assessment for the timeline.

## Change-based checks and the first analysis

Checks marked *baseline* compare with the host's baseline. On a host's first
analysis, the bundle *is* the baseline, so they don't run, and the output
says so and why (no baseline yet; this bundle is the baseline; the baseline
is newer than this bundle). Every other check runs on every bundle
(DESIGN.md §7).

## The checks

### 8.1 Kernel and system health

| Check | What | Band |
|---|---|---|
| `kernel.oom_kill` | out-of-memory kills, per program | medium for security and logging services (sshd, auditd, rsyslogd, journald, fail2ban…), else low hygiene |
| `kernel.segfault` | segfaults in a program holding a listening socket, or of any program 3 times or more | medium if network-facing and repeated, else low |
| `kernel.errors` | kernel oops/BUG (low, compromise), hung tasks and machine checks (low, hygiene) | low |
| `kernel.taint` | taint by a module that no listed module explains (a module hiding itself) | critical; medium when the logs show a tainting module loaded and since unloaded |
| | the kernel tainted since the baseline | high if by a module (P, F, R, O, E), else low |
| | an out-of-tree, unsigned, proprietary or force-loaded module | high if loaded since the baseline; otherwise medium, on every analysis (the baseline's own bundle may never have been analysed) |
| | a tainting module load in the kernel log | medium |
| `kernel.core_dump` | core dumps (medium for network-facing services, else info hygiene); new crash dump files since the baseline (low) | |

### 8.2 Reboots

`system.reboot` takes each boot from the journal's boot list (or from
`wtmp`, when the journal lists fewer than two boots, as a volatile journal
does) whose preceding time is within the logs' reach, and classifies it:

- **unclean** (medium): no shutdown recorded since the boot before (no
  systemd shutdown target, no `wtmp` shutdown record, no logind
  power-off): a crash, a power loss or a forced reset;
- **operator** (info): a reboot, shutdown, poweroff, halt or `systemctl
  reboot` through `sudo` within 15 minutes before the shutdown;
- **power button** (info): logind saw the power button (a cloud provider's
  console power-off sends one too);
- **planned** (info): an automatic updater (unattended-upgrades,
  dnf-automatic) ran within the hour before;
- **unexplained** (low): a clean shutdown that neither explains.

Maintenance windows in the whitelist files make unclean and unexplained
reboots inside them informational ([whitelists](whitelists.md#maintenance-windows)).

### 8.3 Accounts and authentication

| Check | What | Band | Baseline |
|---|---|---|---|
| `account.uid0` | an account other than root with UID 0 (critical); a name listed twice in `/etc/passwd` (high) | | no |
| | accounts sharing a UID | medium | no |
| `account.changes` | new accounts | medium | yes |
| | removed accounts (only when both sides were fully collected) | low | yes |
| | a service account (UID 1–999, and `nobody`) that gained a login shell (an empty shell field is `/bin/sh`), a password, or an empty password — in `/etc/shadow` or written into `/etc/passwd` | medium | yes |
| | a new account, or an account's primary group changed, to a root-equivalent group (by GID; GID 0 always) | high (medium for log-reading groups) | yes |
| `account.log_changes` | account and group changes in the logs (useradd, usermod, gpasswd…): seen even when undone before the scan. A change the baseline's own logs held, read from whichever log (the same type, process and fields, within two seconds, so a journal lost at a reboot doesn't bring them back), is informational ("before the baseline"), except one to a root-equivalent group. So is the account this tool signs in as when its setup made it (the server's account setting is "new", as the session recorded it), at the host's first collection: the last creation of that name, within a day before the check, not deleted or renamed since, with the UID the account has now and a primary group that isn't root-equivalent, and its own group when created within seconds of it with that GID ("made by this tool's setup"). Anything else counts, at a later collection too; an earlier attempt's deletion stays low | high for adding to a root-equivalent group, medium for new accounts and members, else low | no |
| `sudo.rules` | new sudo rules (the title says when `NOPASSWD`) | high | yes |
| | rules, or `Defaults` lines, that were there at the baseline in another order now (`order`): the last that applies counts, so the same lines can give other rights. An include has its place among them; comments and aliases don't count | high | yes |
| `group.privileged` | new members of root-equivalent groups (`root`, `wheel`, `sudo`, `admin`, `docker`, `lxd`, `disk`, `shadow`) | high | yes |
| | new members of log-reading groups (`adm`, `systemd-journal`) | medium | yes |
| `ssh.authorized_keys` | new keys | high | yes |
| | changed options | medium | yes |
| | a key that belongs to no local account (hygiene) | medium | no |
| `ssh.guessed` | a login after 5 or more failed attempts from the same address in the 24 hours before. One attempt is logged several times (sshd's line, an invalid-user line, PAM's), so attempts are counted once per connection port and second; PAM failures (with that `rhost`) count only for addresses sshd logged none for | high | no |
| `ssh.login` | a direct root login | medium | no |
| `ssh.login_hours` | logins since the previous collection at hours unusual for the account: its usual hours (UTC, an hour's margin either side for summer time) learned from the account's earlier logins in every stored bundle, each once (by the host's own clock), each login judged against those before it; an hour is usual once logins at it came on two separate days; an account needs 10 logins over 21 days first, until then coverage says how many weren't judged. Past runs' own logins don't count; the account this run logged in as (from its stored session, also behind NAT) isn't judged | low | no |
| | logins from an address no earlier bundle of the host saw a login from (only once earlier bundles hold some login) | medium | earlier bundles |
| `account.password` | `su` use and password changes (info); failed `su`, wrong sudo passwords and refused sudo (low) | | no |
| `sshd.config` | sshd settings added or removed | high for settings that change who can log in and how (PermitRootLogin, ports, key and principal files and commands, PasswordAuthentication, Match, Include…), else medium | yes |
| | settings that were there at the baseline in another order now: sshd takes the first value it finds for a setting. Judged for each setting alone, with its `Match` blocks and the `Include` lines around it. Not for those sshd adds up (`Port`, `HostKey`, `AllowUsers` and the like) | as for one added | yes |
| `pam.changes` | a `pam_exec` line (PAM running a program), anywhere but below | medium | no |
| | a `pam_exec` line in a `pam.d` file that is its package's own as it is now: the same as in the signed package, fetched and checked off the server (content, mode, a root owner, not older than a version seen before), on every check, the first included (`package_exec`). Omarchy's own login files run programs this way. Only with a known mode and a root owner; never an authselect-built file. The program it runs isn't checked by this rule: `package.changed` and `files.unowned` cover it, from the package records on the server | info | no |
| | PAM lines added or removed, in `/etc/pam.d` or in the vendor folders Linux-PAM reads after it (`/usr/lib/pam.d`, `/usr/etc/pam.d`) | high | yes |
| | PAM lines that were there at the baseline in another order now (`order`): PAM takes those of one kind (`auth`, `account`, `password`, `session`) in turn. What the signed package explains counts into the update's low finding, unless a line runs a program | high | yes |
| | a file of PAM's lines, or a folder of them, that belongs to another account than root, or that anyone, or a group other than root's, can write (`writable`) | high | no |
| | PAM files in a folder only one of the baseline and this collection looked in (the vendor folders, before snapshot 24; or after a collector rolled back): named, not judged as added or removed (`first_look`), and a coverage gap says the folders aren't compared until a new baseline: accept one after upgrading the collector. A file the baseline did read (through an `/etc/pam.d` link, or what a link in a folder both looked in leads to) is compared as before | info | yes |
| | a file in `/etc/pam.d` new since the baseline (every line added, none removed, the comparison read whole) whose every line only includes one of the system's own stacks (`password-auth`, `system-auth`, `postlogin`, `common-*` and the like, by `include`, `substack` or `@include`), as a vendor package's service file does: one finding for the file, not a high per line (`include_only`). Only a stack whose own file is where Linux-PAM reads it now (`/etc/pam.d`, then its vendor folders), never `/etc/pam.d/other`, never a file over a service's vendor file, and never a file its distribution package explains (that package's verdict stands). Medium, not lower: the service takes the usual logins in place of whatever applied to it before | medium | yes |
| | PAM lines added or removed in a `pam.d` file its distribution package explains as an update (its own file now and, if it changed, at the baseline too; content, mode, a root owner, no downgrade; #250), none of them running a program: one finding for them all (`package_update`, low); lines added by a package installed since the baseline: one finding (`package_new`, medium); a vendor package's file keeps its lines high and says it wasn't checked. authselect's generated files (`/etc/authselect/system-auth` and the rest) count the same way when they are exactly what authselect builds from the profile's templates in the signed `authselect-libs`, with the baseline's features, and were at the baseline too (#250's P.5); a changed profile or features is its own finding | low or medium | yes |
| | `/etc/pam.d`, or a service's file in it (or what its link leads to), that the collector couldn't read whole: a link it won't follow (one that loops, or onto a network or automounted file system), a hard-linked file, a pipe or a device, a listing cut short; so the login rules PAM reads there can't be seen (`unexamined`; in every collection; only a whitelist rule naming it hides it). Not a missing file or a directory | high for the folder; medium for a file | no |
| | which login rules a service uses changed though no line did, by where its `/etc/pam.d` link really leads (the end of its chain), not the link's text (`service_link`): a file added as a link (medium); an existing one now leading to another file, through its own target or further down the chain (high, as an added line); a link removed, so the service falls back to `/etc/pam.d/other` (medium). Not reported: authselect's own links to its same-named files (`/etc/pam.d/system-auth` to `/etc/authselect/system-auth`). A mail server's `smtp` link through `/etc/alternatives` to its own file for that service (`smtp.postfix`; never an update's leftover such as `.rpmsave`) is low when added or removed with its file, medium when switched to another such file. A new link that an update brought, straight to a file in PAM's own folders (`/etc/pam.d`, `/usr/lib/pam.d`, `/usr/etc/pam.d`), counts into the update's low finding instead (`package_update`) when the signed package has the same link, the baseline's version of it had nothing at that path, and the file the link leads to is as it was at the baseline or is explained by the update too. Any other link a package ships is reported all the same | low, medium or high | yes |
| | new or changed files in a PAM module directory, each the same file as in the distribution's signed package for the version installed (a link: to the same target as the package's link), not older than the baseline's or than one seen since (an update; one finding for them all, `official_update`) | low | yes |
| | the same, but older than the baseline's version or than one seen since (`downgrade`), from a package installed since the baseline (`new_package`), or with a version that couldn't be compared (`version_unknown`) | medium | yes |
| | a module that isn't the file in the distribution's package for the version installed (`differs`; a path several packages list is checked against each one the baseline listed too, and is the package's when one ships it); also an unchanged module, or one at the first collection, so a module swapped before the baseline shows, and likewise one whose package has no such file or a link there (unchanged modules that can't be checked are a coverage note instead) | high | no |
| | an unchanged module whose owner by the package records isn't the baseline's (another package or architecture, several, or none in a complete owner list; a list moved between `pkg.list` and `pkg:amd64.list` for the same installed package isn't a change): checked against the baseline's owner instead (a mismatch is `differs` above), and reported whatever that shows (`owner_changed`); high once an earlier check had found the same file wasn't its package's | medium | yes |
| | a module whose very file (path and hash) an earlier check found wasn't its package's, which this check doesn't show again (its records made it "not checked": package list, version, release): it stays reported (`differs`, "not checked again"), whatever came between (a check without the module, one that stored no results, one where it had changed), until a check finds that file is its package's own; neither this nor `owner_changed` is counted in the coverage note for unchecked modules | high | yes |
| | other new or changed files in a PAM module directory (`added`, `changed`), including those that couldn't be checked against the distribution's package, and any module, the package's own content or not, that others than root can write, that is setuid, setgid or sticky, or that root doesn't own, even when only its mode or owner changed (the summary says why) | high | yes |
| | a PAM module no package installed (any name, not only `.so`: PAM loads a module by its path; also one the scan for unowned files didn't report, when the owner list is complete, and one listed only under package names dpkg and rpm never make; such a name beside a real one is left out and the rest still checked) | high | no |
| | a regular file in a PAM module directory the collector didn't hash (larger than 8 MiB, refused, unreadable), so never checked against a package, or a device file there (`unhashed`); medium when only out of time, and for a PAM module directory listed cut short or not entered all the way down. A vendor's module over 8 MiB needs a whitelist rule naming it and `unhashed` | high | no |
| | a package manager's temporary file (`.dpkg-new`, `.dpkg-tmp`, rpm's `;` and 8 hex digits) in a PAM module directory, no package listing it and no PAM line loading it: an update was running (one a line loads is high, as any module no package installed) | medium | no |
| | a PAM line naming a module by a path outside the module directories (an absolute path elsewhere, or a relative one climbing out with `..`), a path with `..` (a link before it can lead anywhere), an include of a file outside `/etc/pam.d`, and a PAM module directory that leads somewhere else (itself, or a directory above it, a link out of the module directories): modules PAM loads that aren't listed or checked (`elsewhere`). Lines are read as Linux-PAM reads them: a `#` ends a line even in a continuation, blank and comment-only lines inside one are skipped, a bracketed control ends at its first unescaped `]`, `/etc/pam.conf` has a service first. A module built from source under `/usr/local/lib/security` shows this until a rule names it | high | no |
| | a PAM module that is a link out of the module directories (some vendors' installers make one): the module there isn't checked (`elsewhere`) | medium | no |
| | more PAM module files than the collector's limit for owner records (2000; a real system has a few hundred), so not all could be checked (`owners_cut`). Owner records are sent only for files that are there, so made-up paths in a package list don't count | high | no |
| | an owner list left incomplete: a package list not read whole, a broken rpm header, the records out of time or unreadable (`owners_unread`; the summary says why, or that the collector didn't). Low when the reason is only the time allowed or no dpkg, rpm or pacman records, and the baseline had the same: a timeout that is new could be brought on | medium | no |
| | PAM modules not checked because the package list wasn't collected whole (`packages_unread`): low when it ran out of time and the baseline did too | medium | no |
| | unchanged modules whose package, by the records, isn't installed exactly once (an update left half-finished, too) or isn't one of the distribution's signed packages: on Arch and Omarchy, one built on the machine (from the AUR, say) or installed from a file (pacman's `none`; one a repository gave with only a checksum is checked against the signed one), or another build than the baseline's at the same version (`owner_unverified`): one finding per package. Expected for vendor and EPEL PAM modules (Duo's `pam_duo`, Google OS Login, Azure's `pam_aad`, `pam_yubico`): a whitelist rule naming the paths and `owner_unverified` covers them, and doesn't cover a later `differs`. On Rocky and Alma with the vaults turned off, a version no longer in the current repositories counts as the next row instead. High when more packages list a path than the collector sends (8) | medium | no |
| | unchanged modules from a distribution package whose installed version, architecture or file couldn't be found among the signed packages: older than the checker can fetch (older versions off, or before snapshot.ubuntu.com's copies, or an Omarchy build its repository no longer serves), on Arch and Omarchy no build date recorded in the collection checked (one by a collector from before snapshot 33) or a package at the source that doesn't check out (a signature by a packager's key since retired, or over the size limit), Ubuntu Pro (ESM), `-proposed`, an odd name or version (never sent to a lookup), an architecture not covered that isn't the server's own or a 32-bit one in its own directory (`version_unverified`): one finding per package. The whole system not covered (RHEL without a subscription, a release not covered) raises nothing here | low | no |

Logins at unusual hours (DESIGN.md §8.3) need a per-host profile and come
later.

**Expected noise on a new server**, until a [whitelist](whitelists.md) or a shipped profile
covers it: the provisioner's account creation (cloud-init's `useradd` and
`sudo` membership) while those log lines are within reach, though they are
not `new` after the first analysis; direct root logins where admins log in
as root.

### 8.4 Persistence

| Check | What | Band | Baseline |
|---|---|---|---|
| `persistence.ld_preload` | a non-empty `/etc/ld.so.preload` (critical); a process running with `LD_PRELOAD` or `LD_AUDIT` (high: jemalloc and test tools use it too) | | no |
| `persistence.changes` | new cron, systemd, start-up and hook files, and changes to what they run or who owns them (content, size, link, mode, owner — not times alone). Run-time systemd units only when they are services, timers, sockets or paths (every login makes a scope), or settings for one. The same goes for those of a signed-in account. A file in a place of systemd's that the baseline's collector didn't read is judged new only when it changed after the baseline, by the server's own dates: it then counts as an update when it's its signed package's own, and otherwise is a finding that says so. `/run` is made again at each boot, so a file's date there doesn't tell whether it was there at the baseline. One in such a place is a finding that says so, as dracut's `/run/modprobe.d/initramfsblacklist.conf` is on a server whose kernel is told to leave a driver out; only one that isn't hashed is still judged by its change time. Two links there are systemd's own, and an update of it can make them again: `/etc/xdg/systemd/user` to `/etc/systemd/user` isn't a new file of its own, as every baseline's collector read that folder and its files are judged themselves, and Ubuntu's `/etc/modules-load.d/modules.conf` to `/etc/modules` is judged by that file's date. Where the package check explains the link as an update, it counts as one. This holds only while the link's text and where it leads are the ones systemd ships, which the checker knows without the package, and where the package check found nothing wrong. One unchanged since the baseline isn't judged: the report names those that aren't their signed package's own (up to 20), to look through before a new baseline accepts them; in `/usr/lib`'s `tmpfiles.d`, `modules-load.d`, `modprobe.d` and `binfmt.d`, those a package owns and has a checksum for, by the server's own records, are counted (whether they are as the package made them is `package.changed`'s), and one changed since the baseline only if packages were updated since; one no package owns is medium, new or changed, whether or not packages were updated. A link in a unit folder, or one of the system's cron, start-up or package-hook files or in their folders, to a file elsewhere is judged by that file too (low when packages were updated and it is in `/usr`, outside `/usr/local`, as podman's and netplan's generators are, unless the server's own records name no package for it; the signed package vouches only for where its link points; where the system's links lead to files in `/usr` that a package owns by the server's own records, those an update changed count into one low finding for each kind), and so are the drop-ins or units behind a linked folder, and the files read behind a linked folder of fish's, lightdm's or dnf's in `/etc`, or of Omarchy's hooks in a home. A file that isn't hashed, in any of these places or behind a link there (its content could be any file's, as it has a second name; it's larger than the limit; or its name is one the collector never reads) is judged by its change time: a new one is a medium finding (low as an update's, as above; where a baseline from before 0.3.12 said that it couldn't read a file the collector looks for by name, such as `/etc/crontab` with a second name, that file is new only if it changed since). So is a link that says the same but leads to another file, as a link on the way there was moved. The two lists of device nodes `kmod` makes at each boot (`static-nodes.conf` and `kmod.conf` in `/run/tmpfiles.d`) aren't judged while they are root's and hold nothing but nodes only root can open and folders, under `/dev`. A changed or new file its distribution package explains as an update (the signed package's own file now, and, if it changed, at the baseline too, for the baseline's version: content, mode, a root owner, no downgrade; #250) counts into one low finding (`package_update`), and so does one whose content is as at the baseline and only its mode changed, to the package's own, taking permissions away and adding none (an update put back a mode the image had changed: Rocky's `rc.local`); one from a package installed since the baseline, into one medium finding (`package_new`); a vendor package's file keeps its band and says it wasn't checked. A desktop's start-up places count as start-up files (the Arch and Omarchy plan, decision 2): Hyprland's configuration in a home (`.config/hypr`, since a file or a key binding there can run any command; Omarchy's backups such as `hyprland.lua.bak.…` aren't judged, as only a configuration file that names one makes it run), and where Omarchy's Lua finds a module before it (`.local/state/hypr`, `.local/state/default`, `.config/default`) or loads every file (its toggles and workspace layouts in `.local/state/omarchy`, the theme's `hyprland.lua`: switching theme or a toggle changes them), Omarchy's hooks (`.config/omarchy/hooks`: a hook and the files in its `.d` folder run on that event, `post-boot` at every boot; its `.sample` examples don't run and aren't judged), the session's environment (`.config/environment.d`, `.config/uwsm`, systemd's `user.conf` and `user.conf.d`, where an `OMARCHY_PATH` moving where Omarchy's defaults load from would be set), desktop sessions (`wayland-sessions`, `xsessions`, the system's and a home's) and display managers' settings (greetd, sddm, lightdm, gdm); a place an older baseline's collector didn't read isn't judged new against it, unless the file changed after the baseline. A link in a home's start-up folder (a dotfiles tool's) is judged by the file it leads to as well; the first time its target is hashed (a baseline from before A.5c) isn't a change. A new account's start-up files copied from `/etc/skel` (what `useradd -m` makes) count into one low finding (`skel_copy`): each in the home of an account added since the baseline, owned by it, in a home whose start-up files are all new (not root's), a regular file with the same bytes as `/etc/skel`'s at its place, which is unchanged since the baseline, and no one else able to write it. Anything else keeps its band. (`/etc/skel` itself isn't checked against its package here: an `/etc/skel` changed before the baseline is trusted, as the baseline is). A new or changed file in a home's `~/bin` or `~/.local/bin` (which the stock start-up files put ahead of the system's folders on PATH) named like another system command (in `/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`, `/usr/local/bin`, `/usr/local/sbin` or `/snap/bin`) is medium, one each (`home_bin_system`; a tool updating itself, such as pip, does this); one whose name can't be checked, because the system's names weren't recorded whole, is medium too (`home_bin_unchecked`); any other there counts into one low finding (`home_bin`). One named like a privilege, password or hiding command (`sudo`, `su`, `ssh`, `passwd`, `ls`, `ps` and the like) is `persistence.homes`', in every collection. A home start-up file this collector looks for and the baseline's didn't (`~/.bash_aliases` and `~/.bashrc.d` before they were collected) isn't judged new against it unless it changed after the baseline (then uncertain): the assessment says so, and a new baseline compares it | high for `/etc/ld.so.preload` and `/etc/ld.so.conf`, and for the file one that is a link leads to; low for files packages install (`/usr/lib`, `/lib`, `/usr/share`) when the package lists changed too (an update); else medium | yes |
| `persistence.unit_folders` | systemd was told to load services from a folder that isn't one of its own, by one of its variables (`SYSTEMD_UNIT_PATH`, or the one for its generators) or as it says itself, for the server or for an account: new since the baseline high; medium without a baseline, or with one from before 0.3.14, which didn't look. The folder's files are judged as any unit is. An account's `XDG_CONFIG_HOME` and the like, which desktops use, give no finding; the units in the folders they name are judged too | high, medium | no |
| `persistence.start_programs` | a program that the firmware can start from anywhere on the start-up disk (`/boot/efi`, `/efi` or `/boot`, if it has an `EFI` folder) that is new or changed since the baseline, where no package owns it and no installed package has the same file. High where every such program was a package's at the baseline, as on Ubuntu (`program`). Medium where the server had some of its own, as Arch does (`own`), and low there when a package they are built with was updated since the baseline (`updated`). A new or changed `grub.cfg` there: medium (`settings`), unless it only hands over to another one and names the same disk and file as before: the RHEL family's grub package writes the installer's again in other words. A rescue kernel that no installed kernel is the same as: medium (`own`), as it outlives the one it was copied from. A copy of a program that was there at the baseline isn't one. If only one of the two checks could look at the disk, the disk isn't mounted there any more, or a program couldn't be read, the coverage says so. The start-up archive (initramfs) isn't compared: each server builds its own | high, medium, low | yes |
| `persistence.at_jobs` | queued `at` jobs | medium | no |
| `persistence.homes` | users' own systemd units and autostart entries, by name, in any home directory (wherever it is) (their contents are hashes only by default, policy §7; changes show in `persistence.changes`), and the units in memory for signed-in accounts (`/run/user/<UID>/systemd`), but for what systemd makes there itself: login scopes, and units that start nothing, or are made of an autostart entry or a package's D-Bus service (against a baseline from before 0.3.14, which didn't look there, one counts for half in `persistence.changes`); lingering users, whose units start at boot (low) | info | no |
| | a file in a home's `~/bin` or `~/.local/bin` named like a privilege, password or hiding command (`sudo`, `su`, `ssh`, `passwd`, `ls`, `ps`, database clients, `docker`, `kubectl` and the like, whether or not the system has one), which runs instead of it for that user, or one that couldn't be examined: in every collection, baseline or not (not a link to the system's own command of that name) (`home_bin_shadow`; only a whitelist rule naming it hides it) | high | no |

### 8.5 System binary integrity

| Check | What | Band | Baseline |
|---|---|---|---|
| `package.changed` | package files whose content differs from their package: programs intruders replace (`ps`, `ls`, `ss`, `sshd`, `sudo`, `su`, `login`, shells, `systemd`…), the loader, libc, libpam, PAM modules | critical | no |
| | boot loaders and kernels (`*.efi` and `vmlinuz…` in `/boot` and `/efi`, and the files in `/usr` they are copied from), changed or missing. A kernel in `/boot` on the RHEL family is compared with what its package says of the one in `/lib/modules`, as it has no content for the copy; on Arch, `persistence.start_programs` compares the copies. When the start-up disk isn't mounted, though it was at the baseline, the coverage says so instead | high | no |
| | a file of a Debian or Ubuntu package that is a link now, or no regular file: changed, by what file it is | as above | no |
| | other programs and libraries | medium | no |
| | other package files | low | no |
| | edited configuration files (hygiene) | info | no |
| | on RHEL, rpm's other differences: a set-user-ID or set-group-ID bit gained, capabilities changed, a link pointing elsewhere (high); another mode change, owner or group (high for critical programs, else medium) | | no |
| | on Arch, a file or folder that the group `root` may now write and others gained nothing, when no other account is listed in that group, nothing runs in it as another account and the file has no access list (Linode's Arch image ships `/etc` so); never a critical program. Not seen here: accounts kept in a directory service, a password set for the group, and a process's supplementary groups | low | no |
| | the package managers' checksum lists changed (expected after updates; a rewrite to hide a replaced file shows here too) | low | yes |
| `files.privileged` | a set-user-ID, set-group-ID or capability file new since the baseline | high | yes |
| | outside the system directories (or a device node there), or one no package installed with set-user-ID, set-group-ID or root-equivalent capabilities (`cap_setuid`, `cap_sys_admin`, `cap_dac_override`…) — only when package ownership was loaded completely | high | no |
| | a file already listed that gained capabilities or set-user-ID or set-group-ID since the baseline (dpkg doesn't record capabilities) | high | yes |
| | outside the system directories includes files right in `/` | | |
| | a capability attribute that can't be read | medium | no |
| `files.unowned` | executables in system directories no package installed (only when package ownership was loaded completely): new ones high (medium in `/usr/local`, `/opt`, and for files packages generate after installing, such as Python caches); others medium (info for those), on every analysis | | no |

On the RHEL family, a package's own service can set the mode of its folders: at each start systemd gives a service's state, cache and log folders (`StateDirectory=` under `/var/lib`, `CacheDirectory=`, `LogsDirectory=`) the mode its unit asks for, 0755 unless it says. AlmaLinux 10's `fwupd` package ships `/var/lib/fwupd` as 0700, and its service opens it for reading. `package.changed` doesn't report a folder whose mode alone differs, when it is exactly the mode a service of the same package gives that folder, neither its group nor others may write there, and its group gained nothing that everyone didn't (an access list would show there). It counts only when the unit is exactly its package's, by the digest in rpm's database on the server, and nothing outside the package may set it differently: a system unit of the same name elsewhere, a drop-in for it, for another name of it or for an instance of a template, or an administrator's drop-in for every service leaves the difference reported, whatever the drop-in says, and so do a unit folder reached through a link and units that couldn't all be listed, a home's included. A masked service explains its folder still.

On Arch, a package can set a file's mode and owner after installing it: systemd-tmpfiles' rules (`z /var/log/journal 2755 root systemd-journal`), Postfix's own table (`/etc/postfix/postfix-files`, which makes `postdrop` set-group-ID), and nginx, which gives its temporary folders to its worker account. `package.changed` doesn't report a mode, owner or group that the file's own package declares so. The declarations count only from a package installed from a repository, and only when the file is exactly its package's, by the SHA-256 in pacman's database on the server. As systemd-tmpfiles reads them, a file of the same name in `/etc` or `/run` hides the package's, and the first line for a path is the one in force: an administrator's earlier line, a line that only applies when creating the path, a line that sets nothing, or one whose specifiers or globs could name the path, leaves the difference reported. A path's own line wins over a folder's `Z` line, which reaches only below a path three levels deep or more. When a tmpfiles file couldn't be read, or names a path in quotes or with escapes, nothing is explained from tmpfiles. nginx's temporary folders may have its worker account as owner, with the group unchanged. The line in force must match the file's whole state now: its mode, and its owner and group by number (an account or group name given twice explains nothing). That is the same database the expected modes and owners come from, so root on the server could change both; checking package files against the signed packages off the server is a later step. A declaration never explains a program gaining set-user-ID, or set-group-ID unless Postfix's table declares it.

A package's own set-user-ID programs are ordinary and not reported; walk
errors are coverage gaps, not findings; systemd's own masking device nodes
(`/run/systemd/inaccessible`) are left out.

### 8.6 Files in unusual places

| Check | What | Band |
|---|---|---|
| `files.scratch` | programs (ELF) and scripts (`#!`) in `/tmp`, `/var/tmp` and `/dev/shm`, recognised by their first bytes — an execute bit alone isn't enough (unpacked files carry them) — and grouped by the directory directly under the scratch place | high for programs, medium for scripts |
| `files.deceptive` | names of only dots or spaces, with leading or trailing spaces, posing as kernel threads or system programs (high), or with control characters (medium); a hidden name alone (`.X11-unix`) is not reported, nor a system program's name on a link or in a `bin/` directory (a virtualenv's `python`) | |
| `files.dev` | regular files under `/dev` (high); hidden or misplaced entries there (medium); a device node anywhere else (`mknod /dev/shm/.k c 1 1`, a copy of `/dev/mem`) (high) | |
| `files.web` | (a script is one by its name or its `#!` line, not by an execute bit alone: PHP runs a web shell whatever its mode, and an ACL's mask shows as the group's execute bit on logs and uploads; but a file with an execute bit whose first bytes the collector couldn't read — a hard link it refused, an unreadable file — counts, as it may be a program) a new script in a web root since the baseline, or one whose content changed (a few lines added to `index.php`; times alone don't count); a program; a script in an upload directory; a script behind a second extension that a handler maps (`shell.php.jpg`; not `.pl`, `.py`, `.sh`, `.rb`, which run only as CGI scripts — and `validators.pl.xlf` is Polish) | high |
| | a link out of the web root (relative targets resolved), except to system programs and libraries | medium |
| | `.env`, `.htpasswd`, `.git` and the like inside a web root (exposure) | medium |
| | new or changed scripts **outside what the web servers serve**, one finding per application folder and the folder below it (`/var/www/app/vendor`, `/var/www/app/var`): no request reaches them, but the application may run them, and a deploy rewrites hundreds | low; medium when the whole application has at most three such files (a lone edit, as a backdoor in `vendor/autoload.php` is) |
| `files.backdated` | programs and scripts changed long after their stated modification time (archives keep old times too, so weak alone; grouped by directory); impossible times. In a web root, a script (not a program) in a Composer package's own folder (`vendor/<vendor>/<package>/`) of an application whose `vendor/autoload.php` was listed, in no upload, scratch or hidden folder, and changed no later than a minute after that `autoload.php` or the application's `vendor/composer/installed.php` (Composer writes its record of the packages there after them, whenever it changes: every package change, and a new version or commit of the application; it rewrites `autoload.php` only when that changes), is informational: Composer unpacks packages with their own dates. At a first collection that is all there is to go on. Anything else beside it still counts, and a change after the baseline is `files.web`'s | low (info for a Composer package's) |
| `files.covered` | something mounted over a system folder, in one, or over a folder that holds one (`/usr`, `/etc`, `/boot`, `/efi`, `/opt`, cron's and at's jobs, the package manager's database, `/var/log`, the databases of logins and of dnf's history, the list of users whose services start without a login, and the folders in `/run` that systemd and udev read): the files that were there are still on the disk, but neither this tool nor the server's programs see them. New or changed since the baseline | high |
| | the same at a first analysis, or with a baseline from before 0.3.14, which didn't look at mounts | medium |
| | a disk's own file system, or a Btrfs subvolume, where servers do have one (below), if it is new or another one since the baseline (`disk`). Mostly an administrator's; accept a new baseline if so | low |
| | such a disk, or the start-up disk, set to connect only when it's used since the baseline (`automount`) | low |
| | something mounted over one of the kernel's own lists in `/proc` or `/sys` that this tool reads, such as `/proc/modules`, whatever the baseline had (`kernel`) | critical |
| | something mounted over a system folder, as the search saw, that the kernel's list of mounts doesn't show: hidden from the list, or mounted only for moments (`unlisted`) | high |
| | not every mount could be looked at: the kernel's list couldn't be read to its end, or has over 1,000 in these places or covers over 100,000 processes (`unread`) | high |

`files.covered` judges what is seen at each place, so the mount on top. It leaves out a folder mounted over itself, which hides nothing, and the mounts that servers have as they are set up (a disk, or an automount, only if it was there at the baseline, or there is none to compare with): a local disk's own file system (not a folder of one, nor one kept in a file, in memory or on the network) on `/usr`, `/usr/local`, `/boot`, `/boot/efi`, `/boot/firmware`, `/efi`, `/opt`, a folder in `/opt`, the package manager's database, `/var`, `/var/lib`, `/var/log`, `/var/log/audit`, `/var/spool` or `/var/spool/cron`; systemd's automount of the start-up disk; `/run` itself; a container's `/etc/resolv.conf`, `/etc/hostname` and `/etc/hosts`; and in `/proc` and `/sys`, the kernel's own file systems (the server's own copies, and with all of the kernel's lists) and LXC's `/proc/stat` and `/proc/uptime`. An empty file system over the whole of `/sys` or over `/sys/fs/selinux`, as systemd-nspawn and Podman have, is judged as one over a system folder. A drive that is connected when it's used counts as the same one whether it is connected or not. A mount that the baseline already had isn't a finding again, but the coverage names it at each analysis, as it does a disk in `/opt`, which isn't searched, and a start-up disk that wasn't connected.

What the web servers serve comes from their configuration (`web_served`: nginx's `root` and `alias`, Apache's `DocumentRoot`, `Alias`, `ScriptAlias`, `AliasMatch` and `ScriptAliasMatch`), with links followed both ways: a served folder reached through a link (Deployer's `current -> releases/7`) and what a link inside a served folder leads to (`public/bundles/x -> ../../vendor/…`) are served too. The collector lists every link in the web roots for this. Only an *application* (a folder directly in a web root) with a folder the configuration names inside it (through the links on that folder's own path, never through a link found inside a served folder, which anyone who can write there could plant), where some listed file lies in that folder as written, is judged this way: outside its served folders only programs are judged as before, and the upload-directory, second-extension and exposure rules apply inside them. Any other application keeps every file counted as served (its root may be named in a file the collector doesn't read, such as an nginx `snippets/` file).

Everything in a web root counts as served — as before — when what is served can't be told: the web servers' configuration not fully collected or naming no folder; a folder written with a variable or relative to the server's prefix (an `AliasMatch` with `$1`); a configuration file included from outside `/etc` and `/usr` (an application's own; RHEL's nginx includes its packaged modules from `/usr/share/nginx/modules`, and `/usr/share/nginx/html` is a web root, so not that); a TCP port 80, 443, 8080 or 8443 held by a program other than nginx or Apache, or by one the collector couldn't name; or a program that serves files itself (`php -S`, Node, Python, Ruby, Java, uWSGI, Gunicorn, Puma, Unicorn, Deno, Bun) listening on any TCP port. That last one is by program name, so it also switches the judgement off for a whole host running, say, a Java or Python service that serves no files (the original false alarms come back there, safely); and a server it doesn't name (RoadRunner, FrankenPHP, a compiled one) isn't noticed. Not seen: a PHP-FPM `SCRIPT_FILENAME` pointing outside the document root, and a second folder an application's server serves from a file included relative to `/etc` that the collector doesn't read (an nginx `snippets/` file).

### 8.7 Live process state

The tool's own processes — its sshd session process and everything under
it — are left out. They are found from the running collector itself (root,
its exact command line), up its parents to the sshd session process, which
must be one whose login the logs show as the tool's own and a child of the
sshd listener. A forged log line alone can't make anything the tool's own.

| Check | What | Band |
|---|---|---|
| `process.hidden` | a process that answers a direct `/proc/<pid>` lookup but isn't in the listing (what `ps` sees) | critical |
| | something mounted over a process's folder in `/proc`, or over a file or folder in it (`covered`): `ps` and `top` then show nothing of that process, or another one's details. The kernel's table of mounts shows it. No ordinary software is known to do it, and such a mount goes away with the process. The tool's own processes are not left out here | critical |
| `process.executable` | running from memory only, from a scratch directory (`/tmp`, `/var/tmp`, `/dev/shm`, `/dev/mqueue`, `/run/lock`, `/var/lock`, `/var/crash`, `/run/user`), from a deleted file in a home; posing as a kernel thread (`[kworker/0:1]` with a real executable) | high |
| | from another deleted file | medium |
| | a deleted system program, when the package lists changed after the process started: an update replaced it under a running service (hygiene: restart it) | low |
| `process.reverse_shell` | a shell or interpreter (sh, bash, python, perl, nc, socat…, by its name, its program's name or its argv[0], so a renamed copy still counts) whose standard input, output or error is a TCP or UDP socket; any process whose input and output are one TCP or UDP socket. Not seen: a shell joined to a socket through pipes (`mkfifo … \| sh \| nc`), where only `nc` holds the socket | high |
| `process.miner` | a known miner by name; or at least half a core on average over ten minutes or more, with a connection to a common mining-pool port on a public address | high |
| `process.injected` | code mapped from a scratch or home file, or a deleted file outside the system directories, or a deleted system library no update explains (high); from memory only (medium: JITs do this too; low when it is libffi's, as firewalld's on RHEL); from shared memory, which `/proc` shows as `/dev/zero (deleted)` or `/SYSV… (deleted)` (medium, its own kind: PHP's opcache JIT; info only for `/dev/zero` in the PHP-FPM the system runs (a root master, child of init, whose title names its set-up's configuration, and the workers it started) on x86-64 or arm64, when that set-up makes the JIT buffer, which `opcache.jit=off` still does, nothing is preloaded, and `ffi.enable` keeps FFI from scripts in every set-up, pool and site that can set it, since code a script maps through FFI looks the same; settings not collected whole, or a default the binary's version doesn't settle, leave it medium. The collector lists each mapped path once, so a second such mapping beside the buffer can't be told from it, and settings edited since PHP-FPM started are judged as the files say; the replaced-library hygiene finding is reported beside it when that applies too); system libraries an update replaced, still in use (low hygiene) | |

### 8.8 Network and data transfer

Connections are a sample: only those open (or closing) when the collector
looked; a socket whose process isn't visible still counts, under its
owner's account. Without firewall or proxy logs, transfer evidence is
weak. Rules inside the chains Docker and Kubernetes manage aren't
compared: on a host where that software really runs, a rule slipped into
one of its own chains doesn't show (a new jump into such a chain from an
ordinary chain does; `DOCKER-USER`, where administrators add rules, is
compared). fail2ban's chains aren't compared either, but any rule in them
that fail2ban doesn't write is reported (`net.f2b_chain_rule`).

| Check | What | Band | Baseline |
|---|---|---|---|
| `net.listener` | a new listening port | low | yes |
| `net.peer` | a new outgoing destination for a program (`new_destination`) | low | yes |
| | over a Tor port (9001, 9030, 9050, 9051, 9150) or from `tor` (`tor`) | medium | yes |
| `net.metadata` | a program other than a known cloud agent connected to the metadata address (169.254.169.254, or AWS's `fd00:ec2::254`). Agents are known by the file they run (or, run by an interpreter, their script), in a system directory, never by their self-chosen name; another root program in a system directory (an SDK using the instance's role) is low, unless it is a shell, an interpreter given no script, or a generic tool (`curl`, `nc`, `sleep`…). On AWS, EC2 Instance Connect runs `curl` as root at each login, so expect a medium finding there | medium | no |
| `net.directory` | ★ a process running as a web-server account (`www-data`, `apache`, `nginx`…, by its effective UID) connected to SMB or WinRM (high, `smb_winrm`), or LDAP, LDAPS or Kerberos (medium, `ldap_kerberos`: web apps that log users in against a directory use these). Judged by the account, not a host role, so a domain-joined server's own lookups don't count | | no |
| `net.hidden_listener` | a TCP port that answered the outside port scan, before and after the collection, at one of the server's own addresses, with no listening socket for it in the server's tables (its address or every address, in any network namespace), no firewall rule forwarding or answering for it (DNAT, REDIRECT, TPROXY, NETMAP, SYNPROXY, TARPIT…, other software's chains too) and no IPVS service on it. The SSH port is left out: the collection logged in through it. At one of the server's own addresses it is the port the key exchange answered at: the login port, or 22 when the login port can't be reached there (a forward from another port). Not compared, and the coverage says why, when: the scan is off for the server or had a problem; the server's listening sockets, its firewall's rules or IPVS's services weren't read whole; a rule forwards every port, or ports it can't name; the address isn't one of the server's own (NAT, a load balancer or a proxy in front); something on the tool's own network answered the control try, at an address set aside for documentation that nothing can answer at (192.0.2.1, 2001:db8::1, ports 80, 443 and 61999), as a transparent proxy does. Ports not tried in time, and addresses not scanned, are named in the coverage too, with why: one the tool couldn't reach (no route from its machine, such as an IPv6 address where it has no IPv6), one that answered with another server's host key, or one that didn't show the server's trusted key. An eBPF load balancer (Cilium's) answers with neither a listener nor a rule: the finding says to check that first (plans/outside-port-scan-plan-2026-12-11.md) | critical | no |
| `net.tunnel` | an `ssh` client forwarding: its options read as ssh reads them, up to the destination (`-L`, `-R`, `-D`, `-W`, `-J`, combined like `-fNR`, or `-o LocalForward=`/`RemoteForward=`/`DynamicForward=`/`ProxyJump=`/`Tunnel=`; `ssh host ls -lR` forwards nothing); an sshd session process (not the listener) holding a listening socket, a remote forward into this host (X11's loopback ports 6000–6099 left out) | medium | no |
| `net.config` | `/etc/hosts`, resolver, NSS, TCP-wrapper or firewall configuration files added, removed or changed (`file`), except `/etc/resolv.conf` rewritten with the same settings in the same order, both read whole (NetworkManager's rewrite at a boot): its owner, mode and every setting still count, and except one whose dates or inode alone changed: a file read whole with nothing masked, or a link to the same place when the file it leads to is collected too; loaded firewall rules added or removed, one finding per direction (`firewall`); an nftables base chain (one with a hook), or a table of only such chains, that held no rule and accepted every packet, at the baseline and now, added or removed, is one low finding per direction instead (`empty_chain`): it lets no traffic through and blocks none (a drop policy, a rule, a set, another program's chain, or a chain without a hook, which can be jumped or gone to, keeps it medium); nftables rules no longer readable as JSON though the baseline had them (`json_lost`). fail2ban's nftables table (one named `f2b-…`), which fail2ban makes at its first ban, gone whole since the baseline is one informational finding instead (`f2b_after_reboot`) only when a reboot explains it: only the table's own lines went (the table, its chains and sets that the snapshot summarises, its chains' settings, and the rule fail2ban's nftables action writes, `… saddr @addr-set-<jail> reject|drop|return`: any other rule in it keeps it medium); the host booted after every collection that saw the table (the baseline's, the previous one's; a different boot id where both have one); one fail2ban-server runs, from its packaged script, run by the system's Python (`/usr/bin/python3*`, `/usr/local/bin/python3*`); and fail2ban's own log, its live file among those read, whole from before the boot, carrying on from the previous collection's (the same file, or renamed by one rotation into `.1` or a dateext copy, no smaller: a host not collected between rotations keeps the medium), shows since the boot no ban or restored ban, and one start only, that server's own (its process id, at its start), with no stop after it; and fail2ban's database, read with nothing waiting beside it, holds no ban from the boot on (no database, or one that can't be read, keeps it medium). Anything else, a restart of fail2ban since the boot, a missing or cut-short log or fail2ban not running included, keeps it medium (John, 2026-11-30). A changed or new file its distribution package explains as an update (the signed package's own file now, and, if it changed, at the baseline too, for the baseline's version: content, mode, a root owner, no downgrade; #250) counts into one low finding (`package_update`), and so does one whose content is as at the baseline and only its mode changed, to the package's own, taking permissions away and adding none (an update put back a mode the image had changed: Rocky's `rc.local`); one from a package installed since the baseline, into one medium finding (`package_new`); a vendor package's file keeps its band and says it wasn't checked. authselect's `nsswitch.conf` and the `/etc/nsswitch.conf` link to it count the same way when the file is exactly what authselect builds from the signed templates and the operator's `user-nsswitch.conf`, and that file is unchanged since the baseline (#250's P.5b) | medium | yes |
| `net.firewall_comment` | a string in the nftables rules holding a line break or a quote, or a text listing only a comment could produce (a chain, set or table nft's JSON doesn't list, the same one twice, an unbalanced quote). The text is then compared literally | medium | no |
| `net.managed_chain` | a firewall chain named like one Docker, Kubernetes, Calico, Cilium, fail2ban, Flannel, libvirt or Tailscale writes, or fail2ban's banned-address set in a table named like its own (whose contents aren't compared: they change all the time, though a set a compared rule uses stays compared), while that program isn't running (known by the file it runs) | medium | no |
| `net.f2b_chain_rule` | a rule in one of fail2ban's `f2b-` chains that fail2ban doesn't write, whenever it is there, baseline or not: fail2ban's own rules only test the packet (addresses, protocol, ports, a set, a rate limit; counters) and then reject, drop, log, or jump to another `f2b-` chain; a return only as the bare rule ending its chain, or testing one source address (or, in fail2ban's own `f2b-` table, its banned-address set) with at most a protocol or ports besides; never a goto. Anything else (an accept, a jump elsewhere, a goto, any other return, a mark, NAT, a queue) is reported. Read from nft's JSON, `iptables-legacy-save` and `ip6tables-legacy-save`; an iptables extension older nft's JSON doesn't name (Ubuntu 22.04's 1.0.2) is read from the text listing's rule in the same place, when the text has nft's own shape, every line of that chain's text is a plain rule line, and each of its rules agrees with its line. When nft's rules were read only as text, or a listing was cut short, the chains aren't checked, and a rule whose extension can be read neither way isn't judged: the coverage says so. (fail2ban's chains' settings, their hook, priority and policy, and the rule its nftables action writes in its own table are compared under `net.config`.) | medium | no |
| `net.promiscuous` | an interface in promiscuous mode that isn't a bridge, a bridge port, or enslaved to something (a bond, Open vSwitch); low when a known capture tool (by the file it runs) holds a packet socket | medium | no |
| `net.transfer` | weak signs, mostly material for chains: an archive of 50 MB or more in a scratch place (`archive`, naming its owner and timed by when it last changed, its change time, for the `data-gathered-sent` chain); `curl`, `wget`, `scp`, `rsync`, `rclone`, `nc`… connected to a public address, or the `ssh` an `scp`, `sftp` or `rsync` started (`tool`, seen from its start until the collection); an interface that sent over 1 GB and ten times what it received (`counters`) | low | no |

### 8.9 Outgoing mail

Addresses arrive fingerprinted (policy §7: the local part replaced by a
keyed hash, the domain kept), so recipients are counted and domains
compared without any address being shown; `checker mail-hash` shows how a
known address appears. Only outgoing deliveries count: those into mailboxes on
the host (Postfix's `local`, `virtual` and `lmtp`, Dovecot's LMTP socket,
Exim deliveries with no remote host) don't. Deliveries are counted once
each (a message to a recipient, at its first attempt): retries of deferred mail, and the same
line in the mail log and the journal or in several bundles, are not new
mail. Days are UTC days.

| Check | What | Band | Baseline |
|---|---|---|---|
| `mail.web_user` | mail submitted by a web-server account (`www-data`, `apache`, `nginx`, `http`, `wwwrun`, `lighttpd`): Postfix's `pickup` names the UID, Exim's `<=` line (`P=local`) the user. One finding per account, counting messages. Hosts whose web apps send mail whitelist it | medium | no |
| `mail.relay` | a setting that routes mail elsewhere added, changed or removed since the baseline: Postfix's `relayhost`, `smtp_fallback_relay`, `default_transport`, `relay_transport`, `transport_maps`, `sender_dependent_relayhost_maps`; Exim's `dc_smarthost`, `route_list`, `route_data` (`relay`, a compromise sign); one added or removed with no value, `error` or `local` is a mail server installed or removed, which `software.packages` reports, and isn't one. Relaying open to anyone, while the server listens beyond loopback (`open_relay`, exposure): trusted networks (`mynetworks`, `dc_relay_nets`, `relay_from_hosts`) wider than any one host's own — a /0 to /7 of any kind (IPv6 /0 to /15), or a public network wider than a /24 (/48) — or `mynetworks_style = class`; Postfix restrictions that never refuse mail for other domains (neither `smtpd_relay_restrictions`, which refuses by default, nor `smtpd_recipient_restrictions` has `reject_unauth_destination`, `defer_unauth_destination`, `reject`, `defer`, `defer_all` or `defer_if_permit` before a `permit`; a list with `$variables` isn't judged); Exim relaying to every domain (`*`) | medium | partly |
| `mail.volume` | a day with more deliveries attempted after the baseline was collected than both 100 and ten times the daily average before it (from every bundle's mail logs, over the days they reach back) (`deliveries`); messages waiting (Postfix's deferred queue, Exim's spool) over 500, or 50 or more and ten times the baseline's (`queue`; a baseline without queue counts gets only the 500 limit) | medium | yes |
| `mail.domains` | more than 50 recipient domains, in one day after the baseline, that no delivery in any bundle went to before | medium | yes |

Observed relays (each recipient domain's mail server, for a host that
delivers directly) aren't compared: they change with every new recipient
domain, which `mail.domains` covers.

### 8.13 Containers

From the runtimes' state files (decision 4: never their sockets), compared
by runtime and name: a redeploy replaces a container's ID, not what it is.
Running state comes from the processes' cgroups, which name a container's
ID (`docker-<id>.scope`, `libpod-<id>.scope`…); a running container no
state file described is a coverage gap (a layout not recognised), as are
Kubernetes, k3s, MicroK8s, containerd's own namespaces, LXD, LXC and
rootless Docker or Podman when present.

| Check | What | Band | Baseline |
|---|---|---|---|
| `container.privileged` | a container that holds the host: privileged (Docker's flag; Podman's annotation, or every capability in its bounding set), a bind mount of `/` or of, inside, or holding the host's configuration and kernel interfaces (`/etc`, `/root`, `/boot`, `/proc`, `/sys`, `/dev`), the runtimes' state (`/var/lib/docker`, `/var/lib/containers`, `/var/lib/containerd`, `/var/lib/kubelet`) or sockets (`/var/run` holds `docker.sock`); `CAP_SYS_ADMIN`, `SYS_MODULE`, `DAC_READ_SEARCH`, `SYS_RAWIO`, `BPF`, or `SYS_PTRACE` with the host's processes; a device other than the ordinary ones (`/dev/fuse`, `/dev/net/tun`, `/dev/kvm`, GPUs…). Volumes and tmpfs mounts have no host path and don't count. High when it holds the host in a way it didn't at the baseline (a new container, or a danger gained; Podman recreating it with new IDs in its own mounts isn't one) (`new`); otherwise medium hygiene (`standing`: monitoring agents such as cadvisor or node-exporter; whitelist them by container and image together) | high / medium | partly |
| `container.host_namespace` | sharing the host's process or network namespace, which it didn't at the baseline | medium | yes |
| `container.new` | a container new since the baseline (`new`), or running an image from another repository under the same name (`image_changed`: another tag or digest of the same image is a deploy; `nginx:1.25`, `docker.io/nginx` and `index.docker.io/library/nginx@sha256:…` are one repository). Deploys make containers; what one can do is judged above | low | yes |

### 8.12 Web applications

Web accounts are `www-data`, `apache`, `nginx`, `http`, `wwwrun`,
`lighttpd` and any named at setup (`web_users`, recorded by the collector
as `web_accounts`). Access logs are read only where the organization chose
them (policy §7); without them, `web.new_script_hit`, `web.exploit` and
`web.noise` have nothing to read, and the coverage says so. Network
findings name `address:<network>` entities, which a whitelist rule's
`address` covers when the network lies inside it.

| Check | What | Band | Baseline |
|---|---|---|---|
| `web.worker_child` | ★ live: a process whose parent is a web worker (`php-fpm`, `php-cgi`, `lsphp`, `httpd`, `apache2`, `nginx`; a root master's own root helpers aside), or run by a web account inside a web server's own systemd service (its cgroup: a child `setsid` moved away is still there) with no `sshd`, `sudo`, `su`, `cron` above it (`live`); from the audit log's program starts by web accounts whose login UID is unset — an administrator's `sudo -u www-data …` or a cron job has one — or is that of a running web worker (a web server an administrator started by hand runs under their login), that didn't fail, one finding per account, program and command (`history`). Judged: a shell by what it was asked (`sh -c` with recon, a download, a pipe into a shell, `/dev/tcp`, `base64 -d`, a scratch place…; with no command, interactive), since PHP runs every `exec()` through `sh -c` and each program it starts is judged by its own start; PHP's `sh -c /usr/sbin/sendmail …` (or `msmtp`, `ssmtp`; options and addresses only) left out; download and network tools (`curl`, `wget`, `nc`, `socat`, `openssl`…), schedulers (`crontab`, `at`), recon (`id`, `whoami`, `uname`, `ps`, `netstat`…, `cat /etc/passwd`), and anything run from `/tmp`, `/dev/shm`, a web root or a home (high); an interpreter (Python, Perl, Ruby, PHP's CLI, Node: sites run their own jobs so; medium). A shell's command longer than the collector keeps (4,096 characters from the audit log, 256 KiB for a running process), when what was kept shows none of that, is a finding of its own (`too_long`; medium). At most 50 starts are cited, the most serious first, then one of each different command, with places kept for the first and newest; the finding says how many it leaves out | high | no |
| `web.new_script_hit` | a script added to a web root since the baseline (what `files.web` reports) that answered requests 2xx, its path below some web root matched to the request's (decoded, normalised, cut after the script's name for `PATH_INFO`); uncertain when a file there before also ends in that path (two sites); its account is the web account that owns the file | high | yes |
| `web.exploit` | per source network and attack: answered (medium) when a script took it in its request and answered 2xx, or the server failed (5xx), or a CGI program answered a Shellshock user agent; refused (info) otherwise — static pages, front controllers ignoring a parameter, attacks in user agents | medium; refused info | no |
| `web.errors` | 20 or more 5xx answers from one network within five minutes; upstream error lines count only for a network with no 5xx in the access log (nginx logs one failure in both) | low | no |
| `web.noise` | DESIGN.md §17: refused requests (counted ones, and refused script requests with no attack) as one informational line naming the busiest networks, from 10 | info | no |

### 8.10 Anti-forensics (★ all)

| Check | What | Band | Baseline |
|---|---|---|---|
| `logs.cleared` | against the previous bundle's `/var/log` manifest: a log that is the same file but smaller (`truncated`): the same inode, and the same creation time where both collections read it (a filesystem gives a deleted file's inode number to a new one; where only this collection read it, a file created after the old one's last change is a new file); a key log gone (`deleted`) or a new file in its place, as `sed -i` or `rm` and `touch` leave (`replaced`); the persistent journal's folder or active `system.journal` gone (`journal_removed`). Key logs: `wtmp`, `btmp`, `lastlog`, `auth.log`, `secure`, `syslog`, `messages`, `kern.log`, `audit.log`. Rotation explains it only when a rotated copy really holds the old log: it's the same file, no smaller (renamed). For a truncated log only, an uncompressed copy made since, at least as large, may be copytruncate, which leaves the log itself in place, or someone doing the same: a key log is reported at low, naming the copy, and another isn't reported; one that was already there at the previous collection holds only what it held then; a file merely named like a rotated copy proves nothing. With only a compressed copy as new as the old log (which can't be checked by size), the log is still reported, at medium, naming it. Nothing is read as deleted when either listing was cut short | high for key logs (low with a copy as large made since), else medium | previous bundle |
| | lines of the package history (dpkg's log, pacman's, dnf's history) that the baseline's check, or one since, read and that aren't there now, though older ones are (`package_lines`): rotation takes only the oldest. A line rewritten with another change or another version replaced is missing too. In dpkg's log, times up to 26 hours apart can be one line's, as it writes the local time; each line there stands for one. Not judged when the history wasn't read whole. A server put back from a backup shows the same | high | earlier bundles |
| | nothing left of the package history an earlier check read, its newest line under 300 days old for dpkg's log, or under 395 for the others (`package_record`). Also when all that one of its log files had is gone, though older ones are there (`truncate` of every log leaves the rotated ones). And when the oldest lines are gone from pacman's log or dnf's history, which aren't rotated. Not when only the oldest are gone from dpkg's: a server can be set to keep less | medium | earlier bundles |
| `logs.stopped` | auditd, rsyslog, journald or syslog-ng stopped or failed, not within 15 minutes of a shutdown or boot and not started again within two minutes (an update's restart) (`unit`); the audit daemon ending outside a shutdown and not starting again (`audit_daemon`), which is low when it happened before the server's first start (`audit_image`: AlmaLinux's cloud images come with the audit log of their making), shown by a shutdown in the login records within a minute of it, nothing in the logs more than a day older, no start known from before it, nothing logged between it and the first start, an audit log that begins again then, and a baseline and previous check that are both later; auditing switched off, or audit rules removed and not loaded again within 30 seconds (augenrules deletes all rules before reloading them), as one finding however many rules (`audit_rules`); a logging service that ran at the baseline not running (`not_running`), or running from a different file (`moved`). Nothing about services when the process listing didn't complete | high, or low | partly |
| `logs.journald_config` | journald's effective `Storage=` (main file, then drop-ins in `/etc`, `/run`, `/usr/lib` as systemd orders them) changed since the baseline to `none` or `volatile` | high | yes |
| `history.disabled` | a shell history file linked to `/dev/null` (high, `link`); emptied (medium, `emptied`) or deleted (medium, `deleted`) since the baseline; a system shell start-up file (`/etc/profile`, `profile.d`, `bash.bashrc`, `bashrc`, zsh's) with `unset HISTFILE`, `HISTFILE=/dev/null`, `HISTSIZE=0`, `HISTFILESIZE=0` or `set +o history`, quoted or not (high, `startup`). Users' own start-up files are hashed only (policy §7), so a change there shows in `persistence.changes`, not here | | partly |
| `mac.disabled` | SELinux switched to permissive (`setenforce 0` in the audit log, `selinux_audit`), or turned down since the baseline, running or configured (`selinux`); AppArmor profiles unloaded or no longer enforcing since the baseline (`apparmor`): high when ten or more, or most of them; medium for a few (an upgrade, a removed package). Profiles that come and go with VMs, containers and snaps (`libvirt-`, `lxd-`, `docker-`, `snap…`) are left out | high | partly |
| `agent.stopped` | a security agent (fail2ban, Wazuh, osquery, CrowdStrike, auditbeat, CrowdSec, ClamAV, Defender, SentinelOne, Elastic…) that ran at the baseline, known by the file it runs, isn't running, or runs from a different file (`moved`) | high | yes |
| `clock.jump` | the system clock set ("Time has been changed" from the system's manager, not a user's), not in the ten minutes after a boot; low when a time synchronisation daemon runs (chrony, timesyncd, ntpd, or a hypervisor's: VMware tools, Hyper-V, QEMU agent, PTP) | medium | no |

A journal gap inside one boot isn't checked: it needs the whole journal,
which the collector doesn't read (plan 2.5).

### 8.11 Software changes

| Check | What | Band | Baseline |
|---|---|---|---|
| `software.packages` | packages installed since the baseline, grouped by when they were installed (six hours apart is another group) and named (`installed`); informational when every one is dated inside a run of the automatic updater's service (`apt-daily-upgrade.service`, `dnf-automatic*`: from its Starting… to its Finished… in the journal, not its timer, PackageKit or unattended-upgrades' shutdown helper) (`automatic`), or when a maintenance window covers the group. Where the baseline's collector couldn't read rpm's newest changes (before 0.3.12 none read rpm's log, and AlmaLinux 10's cloud image has some of its packages only there), packages that rpm's own record dates before the baseline are one finding of their own (`unseen`, low like the others), until a new baseline is taken; it names the first 40, and `checker changes HOST --all` lists every one. That date is the server's word, so it takes nothing off their weight. One that the check just before this one read the whole list without is reported as installed, and so are attack tools and compilers. A signing key in rpm's database is `software.repository`'s, as ever. Packages removed (`removed`, low; removals carry no time, so no window covers them). Upgrades (`upgraded`, informational). On Arch and Omarchy, packages built on the machine (from the AUR, say) or installed from a file (pacman's `none`: no signature and no repository's checksum; a repository's package installed with only a checksum, as Omarchy's offline installer leaves hundreds, is checked against the signed one like any other) are said apart, one finding each with its version (`foreign`, low; no updater's run or window makes them informational); a package that came from a signed repository at the baseline and is now one of those, under the same name, at the same version or another (`replaced`, medium: a rebuilt openssh put in with `pacman -U`, say). On Omarchy, one of those under a name Omarchy's repository has, whenever it was installed (`omarchy_name`, medium, in place of `foreign`; the names come from Omarchy's package list, which the checker's machine downloads with the signed packages, and a coverage line says when it couldn't). A rule hiding any of these must name the variant and the package. A baseline that didn't record how a package was installed (a collector from before) can't show its replacement: a coverage line says for how many, until a new baseline is taken. Every one there is listed in the coverage section, its files "checked on the machine only" | low | yes |
| `software.repository` | a repository or signing-key file added, or changed in content or ownership (`repository`, `key`), medium; a file the package manager doesn't read (`.rpmnew`, `.save`, `.dpkg-dist`…) low. Repository files their distribution package explains as an update (the signed package's own file now, and, if it changed, at the baseline too: content, mode, a root owner, no downgrade) count into one low finding (`package_update`; on Arch and Omarchy the mode isn't compared with the package's, and has to be the baseline's; `dnf.conf` runs plugins too, so its update also counts in `persistence.changes`), and so does one whose mode alone changed, to the package's own, by an update that took permissions away and added none, which is hidden only by a whitelist rule that names it; a signing key never does. A key imported into rpm's own database (a new `gpg-pubkey`), medium (`key`). pacman's repositories, in `pacman.conf`'s order: one added above others, high, since pacman takes each package from the first repository that has it (`above`; also when more repositories stand than the collector sends); added last, medium (`repository`); the order changed, medium, or one removed, low (`order`); a repository whose packages need no valid signature now, high (`signatures`): its package level `Never` or `Optional`, or `TrustAll`, each aspect taken from its own `SigLevel`, else `[options]`', else pacman's default, as pacman merges them. `above` and `signatures` are hidden only by a whitelist rule that names them. | | yes |
| `software.tools` | an attack or tunnelling tool installed as a package (nmap, masscan, ncat, proxychains, chisel, hydra, sqlmap, impacket…: `attack_tool`, medium); a compiler (gcc, clang, Go, Rust: `compiler`, low). A tool unpacked from an archive or installed with pip isn't a package and isn't seen here (`files.unowned`, `software.global` may) | | yes |
| `software.global` | Python packages installed system-wide by hand (in `/usr/local/lib*/python3*`) or Node packages installed with `npm -g` (not the `npm` and `corepack` Node.js ships) | low | yes |

### Threat packs (plan 4.3–4.6)

Checks over the threat packs in force (`checker packs`): each pack's
exposure is judged once per analysis (`checker/packs/exposure.py`).
`checker analyze`, `checker report` and `checker run` apply every pack in
force, on every host analysed; each assessment records the packs it
applied (id and version: a version's content can't change once accepted),
and a pack in force that couldn't be used is a coverage gap. A pack added
or retired applies to evidence already collected at the next analysis:
`checker analyze --all` analyses every host's latest bundle again, and a
report analyses a host again when the packs in force differ from those
its stored analysis applied, or why one isn't applied changed. An
analysis also keeps each pack's exposure (status, share of the window,
from and until), for the report's timeline and a run's "needs a look".

**Which packs apply to a host.** A rule says it: `all` (the default),
`none`, `only: ID, ...` or `except: ID, ...`. A host's own rule wins
(`checker hosts packs HOST RULE`; `default` clears it), then its group's
(`checker config set packs.group_apply.GROUP RULE`; `default` clears
it), then the configuration's (`checker config set packs.apply RULE`).
`checker hosts packs HOST` says which rule is in force and which packs
it applies or holds back, and points out a pack it names that isn't in
force (a typo, or one not added yet); `checker config show` gives the
configuration's and groups' rules, and points out a group no host is in.
Each change made with these commands is recorded with who made it and
when (`checker config history`: `hosts.HOST.packs`, also when a host
with its own rule is removed, `packs.group_apply.GROUP`, `packs.apply`);
an edit made to `hosts.yaml` or `config.yaml` by hand is not. A pack held
back from a host is a coverage gap in its analysis ("held back by the
host's setting"), not a problem: nothing it would find is looked for
there, and its exposure doesn't raise that host's prior. A pack named in
a rule needn't be in force yet. `checker analyze` and `checker report`
say a pack that can't be used on stderr and in the gaps and still exit
0; `checker run` counts it as a failure (see docs/scheduling.md).

| Check | Finds | Band | Baseline |
|---|---|---|---|
| `pack.exposure` | exposure, not compromise: a package or an application install before the pack's fix (`vulnerable`, high), one whose version can't be judged against it, or a web root cut short where an install may be missing (`cant_judge`, medium; counted as exposed), the host exposed for part of the window and fixed since (`was_exposed`, low), a service still running code from before the fix (`stale_code`), a pack's mitigation not in place (`mitigation_missing`: high while vulnerable, medium once fixed). Exposure raises the prior instead ([scoring](scoring.md)) | | no |
| `pack.detection` | a pack's own rule, for a host the pack's threat reached: events matching the rule (at least so many within a span, apart for each value of a field such as the source network), or snapshot items present, absent, or added, changed or removed since the baseline (never the sections exposure is judged from). Each counts either while the host ran a vulnerable version, to the fix or the window's end (`while_exposed`: an attack attempt), or from its exposure on to the collection, fix or not (`since_exposed`, the default: someone already inside stays); what the snapshot shows now counts only when that time runs to the collection. Its band follows the pack's ratio (at most 20: high); the variant is `pack-id/detection-id` | from the ratio | for changes |

A pack can also name a check built into the tool (never a pack's own):
that check's compromise findings in the time its detection counts weigh
as the pack says (at most 100, and at most one band up: low to 4,
medium to 20, high to 100), never less than the check says, and name
the pack (`raised_by_pack`, shown in the report). Nothing counts for a
host the pack doesn't affect, or whose only sign is a package listing
collected in part. A detection whose data the collection lacks (what it
says it needs, and the logs its event types come from: web requests, web
errors, program starts; requests' content types and every web request,
which no log format the tool reads gives), whose check didn't run, that
needs a baseline there isn't, or whose matching ran past the analysis's
budget, is a coverage gap, said once.

## MITRE ATT&CK techniques

Each finding names the techniques from [MITRE ATT&CK](https://attack.mitre.org/)
(Enterprise, v20.1) it is evidence of, most telling first, at most three: in
the JSON report's `attack`, and with their names in a finding's details in
the HTML and PDF reports (as plain text: a report links to nothing outside
it) and the web interface (linked to MITRE's pages). They describe a
finding and play no part in its band or the score.

A finding is evidence that something was done, so it names what was done
(a new authorized key is T1098.004, SSH Authorized Keys), not every
technique that could have led to it. Where none fits, it names none. Hygiene
findings and informational ones (after whitelists and maintenance windows)
name none, and exposures only where one fits. A threat pack's findings name
what the pack says ([packs](packs.md)): its own detections' techniques, and
for its exposure findings, what exploiting its threat is, except where a
version only couldn't be judged.

The mapping is `checker/attack.py`, by check and, where kinds differ, by
variant. `scripts/attack_names.py` takes the names from MITRE's own data and
refuses an ID MITRE has revoked or deprecated; it writes the table below.

<!-- attack table: written by scripts/attack_names.py --docs -->

| Check | Kind | Techniques |
|---|---|---|
| `files.scratch` | | [T1105](https://attack.mitre.org/techniques/T1105/) Ingress Tool Transfer |
| `files.deceptive` | | [T1036.005](https://attack.mitre.org/techniques/T1036/005/) Masquerading: Match Legitimate Resource Name or Location<br>[T1564.001](https://attack.mitre.org/techniques/T1564/001/) Hide Artifacts: Hidden Files and Directories |
| `files.dev` | | [T1564.001](https://attack.mitre.org/techniques/T1564/001/) Hide Artifacts: Hidden Files and Directories |
| `files.web` | `new_script`, `changed_script`, `upload_script`, `double_extension` | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) Server Software Component: Web Shell |
| | `program` | [T1105](https://attack.mitre.org/techniques/T1105/) Ingress Tool Transfer |
| | any other | none |
| `files.backdated` | | [T1070.006](https://attack.mitre.org/techniques/T1070/006/) Indicator Removal: Timestomp |
| `files.privileged` | `device` | none |
| | any other | [T1548.001](https://attack.mitre.org/techniques/T1548/001/) Abuse Elevation Control Mechanism: Setuid and Setgid |
| `files.covered` | `unread` | none |
| | any other | [T1564.013](https://attack.mitre.org/techniques/T1564/013/) Hide Artifacts: Bind Mounts |
| `files.unowned` | | [T1036.005](https://attack.mitre.org/techniques/T1036/005/) Masquerading: Match Legitimate Resource Name or Location |
| `package.changed` | `program` | [T1554](https://attack.mitre.org/techniques/T1554/) Compromise Host Software Binary |
| | `privilege` | [T1548.001](https://attack.mitre.org/techniques/T1548/001/) Abuse Elevation Control Mechanism: Setuid and Setgid |
| | `permissions` | [T1222.002](https://attack.mitre.org/techniques/T1222/002/) File and Directory Permissions Modification: Linux and Mac Permissions |
| | any other | none |
| `web.worker_child` | | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) Server Software Component: Web Shell<br>[T1059.004](https://attack.mitre.org/techniques/T1059/004/) Command and Scripting Interpreter: Unix Shell |
| `web.new_script_hit` | | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) Server Software Component: Web Shell |
| `web.exploit` | `refused` | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Active Scanning: Vulnerability Scanning |
| | any other | [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application |
| `web.errors` | | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Active Scanning: Vulnerability Scanning |
| `web.noise` | | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) Active Scanning: Wordlist Scanning |
| `account.uid0` | | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Create Account: Local Account<br>[T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation |
| `account.changes` | `new` | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Create Account: Local Account |
| | `removed` | [T1531](https://attack.mitre.org/techniques/T1531/) Account Access Removal |
| | `root_group` | [T1098.007](https://attack.mitre.org/techniques/T1098/007/) Account Manipulation: Additional Local or Domain Groups |
| | `service_login` | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation |
| | any other | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation |
| `account.log_changes` | `created` | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Create Account: Local Account |
| | `deleted`, `locked` | [T1531](https://attack.mitre.org/techniques/T1531/) Account Access Removal |
| | `group_member_added`, `group_members_set` | [T1098.007](https://attack.mitre.org/techniques/T1098/007/) Account Manipulation: Additional Local or Domain Groups |
| | any other | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation |
| `sudo.rules` | | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) Abuse Elevation Control Mechanism: Sudo and Sudo Caching |
| `group.privileged` | | [T1098.007](https://attack.mitre.org/techniques/T1098/007/) Account Manipulation: Additional Local or Domain Groups |
| `ssh.authorized_keys` | | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) Account Manipulation: SSH Authorized Keys |
| `ssh.guessed` | | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Brute Force: Password Guessing<br>[T1021.004](https://attack.mitre.org/techniques/T1021/004/) Remote Services: SSH |
| `ssh.login` | | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Valid Accounts: Local Accounts<br>[T1021.004](https://attack.mitre.org/techniques/T1021/004/) Remote Services: SSH |
| `ssh.login_hours` | | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Valid Accounts: Local Accounts<br>[T1021.004](https://attack.mitre.org/techniques/T1021/004/) Remote Services: SSH |
| `account.password` | `password_changed` | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation |
| | `su`, `su_failed` | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Valid Accounts: Local Accounts |
| | `sudo_failed`, `sudo_denied` | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) Abuse Elevation Control Mechanism: Sudo and Sudo Caching |
| `sshd.config` | `keys` | [T1098.004](https://attack.mitre.org/techniques/T1098/004/) Account Manipulation: SSH Authorized Keys |
| | `authentication` | [T1556](https://attack.mitre.org/techniques/T1556/) Modify Authentication Process |
| | `forwarding` | [T1572](https://attack.mitre.org/techniques/T1572/) Protocol Tunneling |
| | any other | none |
| `pam.changes` | `official_update`, `package_update`, `package_new`, `authselect_config`, `new_package`, `version_unknown`, `first_look`, `package_exec`, `unexamined`, `owners_cut`, `owners_unread`, `packages_unread`, `owner_unverified`, `version_unverified`, `unhashed` | none |
| | any other | [T1556.003](https://attack.mitre.org/techniques/T1556/003/) Modify Authentication Process: Pluggable Authentication Modules |
| `logs.cleared` | | [T1685.006](https://attack.mitre.org/techniques/T1685/006/) Disable or Modify Tools: Clear Linux or Mac System Logs |
| `logs.stopped` | `audit_image`, `audit_daemon`, `audit_rules` | [T1685.004](https://attack.mitre.org/techniques/T1685/004/) Disable or Modify Tools: Disable or Modify Linux Audit System Log |
| | `moved` | [T1036.005](https://attack.mitre.org/techniques/T1036/005/) Masquerading: Match Legitimate Resource Name or Location<br>[T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools |
| | any other | [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools |
| `logs.journald_config` | | [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools |
| `history.disabled` | `emptied`, `deleted` | [T1070.003](https://attack.mitre.org/techniques/T1070/003/) Indicator Removal: Clear Command History |
| | any other | [T1690](https://attack.mitre.org/techniques/T1690/) Prevent Command History Logging |
| `mac.disabled` | | [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools |
| `agent.stopped` | `moved` | [T1036.005](https://attack.mitre.org/techniques/T1036/005/) Masquerading: Match Legitimate Resource Name or Location<br>[T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools |
| | any other | [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools |
| `clock.jump` | | none |
| `container.privileged` | | [T1611](https://attack.mitre.org/techniques/T1611/) Escape to Host |
| `container.host_namespace` | | [T1611](https://attack.mitre.org/techniques/T1611/) Escape to Host |
| `container.new` | | [T1610](https://attack.mitre.org/techniques/T1610/) Deploy Container |
| `kernel.oom_kill` | | none |
| `kernel.segfault` | | none |
| `kernel.errors` | | none |
| `kernel.taint` | `unexplained` | [T1014](https://attack.mitre.org/techniques/T1014/) Rootkit<br>[T1547.006](https://attack.mitre.org/techniques/T1547/006/) Boot or Logon Autostart Execution: Kernel Modules and Extensions |
| | `flags` | none |
| | any other | [T1547.006](https://attack.mitre.org/techniques/T1547/006/) Boot or Logon Autostart Execution: Kernel Modules and Extensions |
| `kernel.core_dump` | | none |
| `mail.web_user` | | [T1496.002](https://attack.mitre.org/techniques/T1496/002/) Resource Hijacking: Bandwidth Hijacking |
| `mail.relay` | | none |
| `mail.volume` | | [T1496.002](https://attack.mitre.org/techniques/T1496/002/) Resource Hijacking: Bandwidth Hijacking |
| `mail.domains` | | [T1496.002](https://attack.mitre.org/techniques/T1496/002/) Resource Hijacking: Bandwidth Hijacking |
| `process.hidden` | `covered` | [T1564.013](https://attack.mitre.org/techniques/T1564/013/) Hide Artifacts: Bind Mounts |
| | any other | [T1014](https://attack.mitre.org/techniques/T1014/) Rootkit |
| `process.executable` | `memory` | [T1620](https://attack.mitre.org/techniques/T1620/) Reflective Code Loading |
| | `scratch` | [T1105](https://attack.mitre.org/techniques/T1105/) Ingress Tool Transfer |
| | `deleted` | [T1070.004](https://attack.mitre.org/techniques/T1070/004/) Indicator Removal: File Deletion |
| | `kernel_thread` | [T1036.005](https://attack.mitre.org/techniques/T1036/005/) Masquerading: Match Legitimate Resource Name or Location |
| | any other | none |
| `process.reverse_shell` | | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) Command and Scripting Interpreter: Unix Shell |
| `process.miner` | | [T1496.001](https://attack.mitre.org/techniques/T1496/001/) Resource Hijacking: Compute Hijacking |
| `process.injected` | `libffi` | none |
| | `memory`, `shared` | [T1055](https://attack.mitre.org/techniques/T1055/) Process Injection<br>[T1620](https://attack.mitre.org/techniques/T1620/) Reflective Code Loading |
| | any other | [T1055](https://attack.mitre.org/techniques/T1055/) Process Injection |
| `net.listener` | | none |
| `net.peer` | `tor` | [T1090.003](https://attack.mitre.org/techniques/T1090/003/) Proxy: Multi-hop Proxy |
| | any other | none |
| `net.metadata` | | [T1552.005](https://attack.mitre.org/techniques/T1552/005/) Unsecured Credentials: Cloud Instance Metadata API |
| `net.directory` | `smb_winrm` | [T1021](https://attack.mitre.org/techniques/T1021/) Remote Services |
| | `ldap_kerberos` | [T1087.002](https://attack.mitre.org/techniques/T1087/002/) Account Discovery: Domain Account |
| | any other | [T1021](https://attack.mitre.org/techniques/T1021/) Remote Services |
| `net.tunnel` | | [T1572](https://attack.mitre.org/techniques/T1572/) Protocol Tunneling<br>[T1021.004](https://attack.mitre.org/techniques/T1021/004/) Remote Services: SSH |
| `net.hidden_listener` | | [T1014](https://attack.mitre.org/techniques/T1014/) Rootkit |
| `net.config` | `firewall` | [T1686](https://attack.mitre.org/techniques/T1686/) Disable or Modify System Firewall |
| | any other | none |
| `net.firewall_comment` | | [T1686](https://attack.mitre.org/techniques/T1686/) Disable or Modify System Firewall |
| `net.managed_chain` | | [T1686](https://attack.mitre.org/techniques/T1686/) Disable or Modify System Firewall<br>[T1036](https://attack.mitre.org/techniques/T1036/) Masquerading |
| `net.f2b_chain_rule` | | [T1686](https://attack.mitre.org/techniques/T1686/) Disable or Modify System Firewall |
| `net.promiscuous` | | [T1040](https://attack.mitre.org/techniques/T1040/) Network Sniffing |
| `net.transfer` | `archive` | [T1560.001](https://attack.mitre.org/techniques/T1560/001/) Archive Collected Data: Archive via Utility<br>[T1074.001](https://attack.mitre.org/techniques/T1074/001/) Data Staged: Local Data Staging |
| | `tool` | [T1105](https://attack.mitre.org/techniques/T1105/) Ingress Tool Transfer<br>[T1048](https://attack.mitre.org/techniques/T1048/) Exfiltration Over Alternative Protocol |
| | any other | none |
| `persistence.ld_preload` | | [T1574.006](https://attack.mitre.org/techniques/T1574/006/) Hijack Execution Flow: Dynamic Linker Hijacking |
| `persistence.changes` | `package_update`, `package_new`, `skel_copy` | none |
| | `home_bin`, `home_bin_system`, `home_bin_unchecked` | [T1574.007](https://attack.mitre.org/techniques/T1574/007/) Hijack Execution Flow: Path Interception by PATH Environment Variable |
| | `cron` | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) Scheduled Task/Job: Cron |
| | `at` | [T1053.002](https://attack.mitre.org/techniques/T1053/002/) Scheduled Task/Job: At |
| | `loader` | [T1574.006](https://attack.mitre.org/techniques/T1574/006/) Hijack Execution Flow: Dynamic Linker Hijacking |
| | `systemd` | [T1543.002](https://attack.mitre.org/techniques/T1543/002/) Create or Modify System Process: Systemd Service<br>[T1053.006](https://attack.mitre.org/techniques/T1053/006/) Scheduled Task/Job: Systemd Timers |
| | `startup` | [T1546.004](https://attack.mitre.org/techniques/T1546/004/) Event Triggered Execution: Unix Shell Configuration Modification<br>[T1037.004](https://attack.mitre.org/techniques/T1037/004/) Boot or Logon Initialization Scripts: RC Scripts<br>[T1547.013](https://attack.mitre.org/techniques/T1547/013/) Boot or Logon Autostart Execution: XDG Autostart Entries |
| | `hooks` | [T1546.016](https://attack.mitre.org/techniques/T1546/016/) Event Triggered Execution: Installer Packages<br>[T1546.017](https://attack.mitre.org/techniques/T1546/017/) Event Triggered Execution: Udev Rules |
| | any other | none |
| `persistence.at_jobs` | | [T1053.002](https://attack.mitre.org/techniques/T1053/002/) Scheduled Task/Job: At |
| `persistence.homes` | `home_bin_shadow` | [T1574.007](https://attack.mitre.org/techniques/T1574/007/) Hijack Execution Flow: Path Interception by PATH Environment Variable |
| | `unit` | [T1543.002](https://attack.mitre.org/techniques/T1543/002/) Create or Modify System Process: Systemd Service |
| | `autostart` | [T1547.013](https://attack.mitre.org/techniques/T1547/013/) Boot or Logon Autostart Execution: XDG Autostart Entries |
| | any other | none |
| `persistence.unit_folders` | | [T1543.002](https://attack.mitre.org/techniques/T1543/002/) Create or Modify System Process: Systemd Service |
| `persistence.start_programs` | `updated` | none |
| | any other | [T1542.003](https://attack.mitre.org/techniques/T1542/003/) Pre-OS Boot: Bootkit |
| `system.reboot` | `unexplained` | [T1529](https://attack.mitre.org/techniques/T1529/) System Shutdown/Reboot |
| | any other | none |
| `software.packages` | | none |
| `software.repository` | `key`, `signatures` | [T1553](https://attack.mitre.org/techniques/T1553/) Subvert Trust Controls |
| | any other | none |
| `software.tools` | `attack_tool` | [T1105](https://attack.mitre.org/techniques/T1105/) Ingress Tool Transfer |
| | `compiler` | none |
| | any other | [T1105](https://attack.mitre.org/techniques/T1105/) Ingress Tool Transfer |
| `software.global` | | none |
| `files.web` (exposure) | | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) Unsecured Credentials: Credentials In Files |
| `mail.relay` (exposure) | | none |
| `pack.detection` | | the detection's own `attack`, from its pack |
| `pack.exposure` (exposure) | `cant_judge` | none |
| | any other | the pack's `attack`, for its threat |

<!-- end of attack table -->

## Coverage

Beside the findings, each assessment says what the collection couldn't see
(DESIGN.md §2 principle 8):

- the bundle's status, if not complete;
- modules not collected;
- modules that failed or ran out of time;
- sources cut short;
- the collector's errors;
- snapshot sections not fully collected, and why;
- no authentication log events, no system journal events, or no boot
  list or records (so logins, kernel messages or reboots can't be checked);
- a host clock more than two minutes off the controller's;
- a time zone assumed;
- each mount that hides files in the system's folders (`files.covered`), each disk of its own
  in `/opt`, which isn't searched, and a start-up disk that wasn't connected;
- start-up programs that couldn't be compared, as only one of the two checks saw their folder;
- the tool's own login not recognised, by its port or its key (NAT, and
  no single login with its key).

It also gives each log's reach: the first and last times of the events the
checks use, from the authentication log, the authentication journal, the
system journal and the login records. Lines no check uses aren't counted,
so a quiet log can reach further back than this says.

## Assessments

Each analysis is stored encrypted beside the bundle
(`<bundle>.assessment-<hash>.age`): the findings, which checks ran (or
waited for a baseline, or failed — a broken check never stops the others),
the coverage, and the counts. An append-only `assessments` table indexes
each one with its bundle, host, time, checks version, baseline, file hash
and an encrypted summary of counts, and the bundle's chain of custody gets
an `analysed` entry. Analysing again (with newer checks, or after a new
baseline) adds an assessment; earlier ones are kept.
