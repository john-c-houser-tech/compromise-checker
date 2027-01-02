# Changelog

This file keeps the shape of the project's history. Detailed notes for each
release live on the [GitHub releases
page](https://github.com/john-c-houser-tech/compromise-checker/releases).

From version 1.0.0, every 1.x version keeps the promises in
[What you can count on](README.md#what-you-can-count-on). Versions below 1.0.0
may change behaviour and output without notice, although the golden reports in
`tests/golden/` pin findings and scores, so any such change is visible and
reviewed.

## 0.3.14 (2027-01-02)

- Security fix: someone with root could mount a folder over one of the system's own, such as a
  folder in `/usr/lib`, and hide the files there. The report didn't name the mount. It said that the
  search left out folders, and then counted other findings for less. Such a mount is now a finding
  (`files.covered`), and so is one over the kernel's own lists, which could hide a kernel module. A
  disk added since the baseline where servers do have one, such as `/usr/local`, is a low finding,
  and so is one set to connect only when it's used. The check covers the logs in `/var/log` too. In
  the folders it covers, only findings about files under the mount count for less, and only if the
  mount is a high finding itself. Btrfs subvolumes in them are searched now. With a baseline from an
  earlier version, the first report says that the baseline didn't look at mounts.
- Security fix: three places where something can start by itself weren't checked. A service in memory
  for a signed-in account, in `/run/user`, is now judged as other services are. A folder that systemd
  was told to load services from is a finding (`persistence.unit_folders`), and its files are checked.
  So is a new or changed program on the start-up disk that isn't from an installed package
  (`persistence.start_programs`), such as a replaced boot loader on Ubuntu. That one needs a baseline
  from this version on. To see which folders systemd uses, the collector now also runs
  `systemctl show --property=UnitPath`, which only reads.
- Security fix: putting lines of sudoers, sshd's configuration or a PAM file in another order can
  give an account more rights, or let someone log in, with no new line. That wasn't reported. Now it
  counts as an added line does (`sudo.rules`, `sshd.config`, `pam.changes`), where the order matters.
- Security fix: setting an rpm package's own install time back made a server look fixed earlier than
  it was. A fix or a removal is no longer dated before the last time the package history, or an
  earlier check, shows that the package was vulnerable. An install time in year 1 no longer stops the analysis.
- Security fix: on Ubuntu, a program replaced with a link to another file wasn't reported. Now it's
  a changed file (`package.changed`), critical for the programs intruders replace most.
- Security fix: deleting a fix's line from the server's record of package changes made the server
  look exposed for less time, which lowered the estimate. On Rocky Linux, AlmaLinux and RHEL that
  wasn't reported, and elsewhere only as a shorter log. Lines that an earlier check read and that
  are gone are now a high finding, or medium if the whole record is (`logs.cleared`). The estimate
  uses the lines and the package lists that the server's earlier checks stored.
- Arch Linux's signing keys are refreshed. Three packagers' keys ran out on 2026-12-31 in the
  versions before this one, which since then can't check the packages they signed.
- The image library that comes with the PDF reports is updated to Pillow 13.1.0, which fixes many
  security problems in reading image files. The reports don't open image files from your servers.
- After an Ubuntu release upgrade, a vulnerable package left from the old release no longer reads as
  "not affected" when a threat pack names it only for that release. The check now says that it can't
  judge the package, why, and counts the server as exposed. Removing the package settles it, if
  nothing needs it.
- The notice of a newer version now stays marked as a security fix when a release you skipped was
  one. Before, an ordinary release soon after a security fix took that warning away.
- On a server made from AlmaLinux 10's cloud image, with a baseline from before 0.3.12, 20 of the
  image's own packages could be reported as installed since the baseline. Older versions couldn't
  see them. The report now says that the baseline couldn't show them. They count as before, until
  you accept a new baseline. With such a baseline, an update that replaces PAM modules reports each
  one as "its version not compared". Once you've looked through the report, accept a new baseline,
  and later updates are compared as usual.
- A start-up or systemd file under `/run`, in a folder that versions before 0.3.12 didn't read, no
  longer says that it changed after the baseline, and neither does a link to one. The report now
  says it isn't known whether it was there.
- With a baseline from before 0.3.12, an update of systemd could leave one of systemd's own links as
  a new systemd file: `/etc/xdg/systemd/user` on AlmaLinux 10, and with package checking turned off,
  also on Rocky Linux and Arch, and `/etc/modules-load.d/modules.conf` on Ubuntu. They're no longer
  reported for the update. The files they lead to are checked as before.
- An update that adds a PAM link of its package's own, as systemd 263 does on Arch, no longer gives a
  medium finding. It counts into the low finding for that update when the signed package has the same
  link, and the file it leads to is unchanged or is the update's too.
- On Rocky Linux, AlmaLinux and RHEL, an upgrade from 9 to 10 no longer moves the date of an earlier
  fix. Before, a threat fixed within days could read as open until the upgrade, which raised the
  estimate. To date later updates rightly too, the collector now also sends the version each
  update replaced, from dnf's history. It already read that file.
- On the same systems, a package that was fixed and later removed now counts as exposed until its
  fix. A vulnerable one that was replaced or removed with no record of it in dnf's history, as an
  upgrade from 9 to 10 or `rpm` by itself does, counts until the latest it can have been there.
  Before, these weren't counted, so an exposure could read as shorter than it was.
- On the same systems, a vulnerable version 9 package still installed on 10, which a threat pack
  names only for 9, no longer reads as "not affected". It can't be judged, which counts as exposed.
- If a threat pack's package was fixed before the server's package history starts, the fix is now
  dated to that start, "at the latest". After an upgrade from 9 to 10 on Rocky Linux, AlmaLinux or
  RHEL, it is dated to the upgrade if that is what brought the fixed version. Before, the package's
  first routine update was taken for the fix, and said as an exact time, so the exposure and the
  estimate came out too high. The later date stays, "at the latest", if something shows that the
  history lacks lines, or if an earlier check shows the package vulnerable after the history starts.
  A package that is gone now, and was fixed already at its first change, counts until that change in
  those cases too; before, it could read as "not affected".
- The report says when a part of the package history wasn't read: a copy of dpkg's log in zstd, a
  package log that is a link, or an update that dnf didn't finish. The history then counts as
  incomplete.
- A PAM file that others than root can write is now a high finding, at the first check too.
- GnuPG's own programs, in `/usr/lib/gnupg`, are now compared with their package. They were left out
  with the folders that hold people's keys. So are programs that share one file under two names and
  that their package lists in `/bin`, such as `bzip2` on Ubuntu 22.04.
- On Ubuntu, a package that another one replaced completely now counts as removed then.
- A boot loader or kernel in `/boot` that differs from its package, or is missing, is now a high
  finding. It was low. On Rocky Linux, AlmaLinux, RHEL and Arch a replaced kernel gave no finding at all.
- Settings that systemd holds in memory for a service, in `/run/systemd/transient`, are now judged.
  They were taken for those of a login.

## 0.3.13 (2026-12-31)

- 0.3.12 took the lines of `/run/tmpfiles.d/static-nodes.conf` and `kmod.conf`, which list the
  kernel's devices and are made again at each start, for new SSH settings. On a server with a
  baseline from an earlier version, that raised the estimate, to 37% on one that should read 7%.
  They're no longer read as SSH settings. There's nothing to accept: once updated, work out the
  latest check again.
- After the update to 0.3.12, the fleet page could say of a server that the check "can see less than
  before", when it sees more. It no longer takes the notes on files that an earlier version didn't
  look for as something the server stopped showing.

## 0.3.12 (2026-12-31)

- Security fix: the checker didn't read every place systemd loads services and settings from.
  Someone who already had root could keep a service there, or a program that runs at each
  start, without its file being reported. Those folders are read now, and so are `tmpfiles.d`,
  `modules-load.d`, `modprobe.d` and `binfmt.d`, whose lines can write files, load modules or
  run commands at each start. Where a service, or one of the system's start-up, cron or
  package-hook files, is a link to a file elsewhere, a change of that file is
  reported too. So is a change of one that isn't read, as it has a second name (a hard link)
  or is very large. Files that were there
  before the baseline aren't reported as new: the report names those that aren't the same as
  in their signed packages, to look through before you accept a new baseline. Those an update
  has rewritten since count into its one low finding.
- Security fix: a running program could be hidden from the check by a mount over its folder in
  `/proc`, which takes root. The check then took it for one that had just ended, or showed
  another program's details in its place. It is reported now, as critical, like other hidden
  programs.
- Security fix: on a server with its start-up files on a disk of their own (`/boot/efi`), as the
  Ubuntu, Rocky and AlmaLinux cloud images have, a new file with administrator powers in the
  system's folders or a home counted for half of what it should. It counts in full now, also
  against a baseline from an older version, and `/boot/efi` is searched for such files too.
  A folder that couldn't be searched, a network mount say, is now a gap in the report.
- Security fix: the SSH library is updated to asyncssh 2.26.0. With older versions, a server made to
  attack the checker could hold up a check, and those of your other servers with it, by sending a
  flood of very small packets (asyncssh's advisories GHSA-q6mf-qv34-2qvr and GHSA-gr49-wq59-mq5v).
- A fresh Arch server made from Linode's image no longer reads "Elevated" on its first check.
  That image ships two system folders writable by the group `root`, which has no other account
  in it, so nobody gained any access. The finding is still listed, now rated low. Where someone
  else could write, it's rated as before.
- A distribution's own update of its repository files (Rocky's `.repo` files, say) is one low
  finding, in place of a medium one for each file, when every file matches the distribution's
  signed package before and after the update. A file that doesn't match, or can't be checked,
  is rated as before. A whitelist rule you have for such a file covers the new finding only if
  it names `package_update`.
- A network configuration file whose dates alone changed, as an update leaves
  `/etc/nsswitch.conf`, is no longer reported as changed.
- On the RHEL family, a package's folder is no longer reported for its mode when the package's
  own unmodified service gives it exactly that mode (AlmaLinux 10's `fwupd` opens its folder,
  Rocky 9's `bluez` closes its own further).
- A new server made from AlmaLinux's cloud image no longer reads "Elevated" on its first check.
  The image comes with an old audit log that ends with a stop, from when AlmaLinux made it. The
  finding is still listed, now rated low, when the login records and the other logs agree that it
  was before the server's first start. A stop at any other time is rated as before. A whitelist
  rule you have for that finding covers the low one only if it names `audit_image`, or no variant.
- A check made while a server builds its start-up image, as a kernel update or Rocky's first boot
  does, no longer takes the build's temporary files for an intruder's, which could read
  "Critical". The check waits up to a minute for the build to end, then looks. Whatever is still
  there is reported as before.
- A damaged entry in rpm's database can no longer stop the check of the other packages' files.
- The installer no longer takes a login prompt that is still starting for another service using the
  machine. On Rocky Linux, an install in the first seconds after start-up could stop, or ask,
  because of it.
- A new AlmaLinux 10 server made from the cloud image no longer reads "Elevated" on its first
  check for its own programs. The image's last package installs are still in a side file of rpm's
  database, which wasn't read, so those programs seemed to belong to no package. The check now
  reads that file too, in memory, and writes nothing.
- After an Ubuntu release upgrade, such as 24.04 to 26.04, a server no longer reads as exposed to
  a threat until the day of the upgrade when the fix came long before. That raised the estimate,
  to "Elevated" on a clean server. The same goes for a fixed package that was removed and
  installed again. A vulnerable package that the upgrade itself removed, which could go unsaid,
  now counts as exposed until then, when the server's package log shows the upgrade. Where
  dpkg's or pacman's log shows it, a package that was fixed and later removed now counts as exposed
  until its fix. Purging a
  removed package's leftover settings no longer counts as the day it was removed.
- The web pages work better with a screen reader, after a run through them with VoiceOver on a Mac:
  - A mistake in a form can be put right from the list of problems in Safari. The link went to the
    box, but nothing typed went in. It now goes to the message beside the box, and the next Tab is
    in the box.
  - A link to a place in a page, such as "See F-1 in order", starts the reading there and not at the
    top, and so does each update of a running check.
  - Labels and table headings aren't in capitals any more: "ACT ON THIS NOW" was spelled out.
  - A page with one box, such as the sign-in code's, says what's wrong once, in fewer words.
- Long lines of evidence wrap, where they scrolled sideways with nothing to show it. "Show each on
  one line" brings that back.
- The Servers page says that the most urgent come first, each step of adding a server has its own
  title, and a form's messages say what to type.

## 0.3.11 (2026-12-26)

- Security fix: a check offered a server the operator's own SSH key
  (`~/.ssh/id_ed25519` and the like, when it had no passphrase) before the key or
  password the server was added with. The server saw that public key, never the
  private one. If it accepted the key, the check logged in with it and didn't
  record which key it used. Only the server's own key or password is offered now.
- The SSH algorithms the tool offers a server are now named, instead of the SSH
  library's defaults: post-quantum key exchange first, then curve25519, and
  nothing that uses SHA-1. The supported systems' own SSH settings all work with
  it. A server set up by hand to take only SHA-1 is refused, before its key is
  trusted: "No matching key exchange algorithm found", or the same about a MAC or
  host key algorithm.
- The account the setup commands make on a server is called `svc-maint` instead of
  `compromise-checker`. Its comment, sudo rule file and key comment no longer name
  this tool, and neither do the commands themselves or what sudo logs of a check,
  so they don't tell an intruder the server is being checked. Servers already set
  up keep working as they are, and the commands on their pages still take the
  account away, now with the rule of one made by hand from an older Help page.
- The Help page links to the full guides on GitHub.
- A server's page says when its SSH takes only older key exchanges, such as P-256,
  which NIST plans to retire after 2030. It's for information: not a finding, and
  not in the estimate. It shows from the server's next check.

## 0.3.10 (2026-12-25)

- Security fix: an intruder could flood a server's logs to hide what they did.
  - A finding about web requests, mail, a web account's commands or a threat
    pack's events lists at most 50, and used to pick the first and newest, or
    only the first, so a serious command in the middle of a flood of harmless
    ones wasn't listed. The most serious are now listed and shown first, then
    one of each different command, path or recipient. A finding says when it
    leaves events out: "50 of 200 logged events are listed, the most serious
    first."
  - A whitelist rule with `correlated_with` checked only the events a finding
    listed, so logins or mail past that number were hidden without a check. Such
    a rule no longer hides a finding that leaves events out, and logins at
    unusual hours are all listed.
  - A web shell's command padded past the 4,096 characters the collector keeps
    showed nothing. It's now a medium finding, "A web account ran a command too
    long to read in full", unless what was kept is already a finding.
- A threat pack can cover Arch and Omarchy (`release: arch`), with versions
  compared as pacman compares them. Omarchy's own builds, and packages built on
  the machine, aren't judged by Arch's fix; where the two can't be told apart, a
  coverage line says so. No pack has an Arch entry yet: 0.3.9 and earlier refuse
  a pack that does.

## 0.3.9 (2026-12-25)

- Security fixes, for text a server, a download or the AI advisor could send:
  - A server that was broken into could log lines with forged times and push an
    attack out of "What happened, in order", which left out the middle of a
    long list. The page now shows every step the findings rest on, 100 to a
    page, and each finding's "in order" link opens the page its first step is
    on. The saved report, which still shows at most 300 events, gives each
    finding its first and latest ones before any finding's others, the most
    serious first.
  - More of the commands run through a web shell are found: a command inside
    `(…)`, `$(…)` or backticks, on a line of its own, or after a variable or
    `env`, `exec`, `nohup` and the like. A name that only appears in quotes, such
    as an `id` column in a database command, no longer counts as a command.
  - The advisor can't offer a rule that accepts an interpreter (Python, PHP,
    a shell and the like) for every account by way of a pattern such as
    `/usr/bin/p*`, or for ones it didn't know, such as `php-fpm8.3`.
  - A pull of the threat packs ends at its time limit whatever the source
    sends, and an analysis no longer waits for one to finish. The check for a
    newer version and an update's downloads have the same limit, 120 seconds
    for each file.
  - Malformed release lists, signatures, package versions, very long patterns
    and very long advisor answers are refused or read quickly. Some could stop
    a command with an error or keep it busy.
  - `checker bundle show` doesn't reopen a collection whose reader ran out of
    memory.
- A report says so when a server keeps logins in the newer login database
  (wtmpdb), which isn't read yet.
- The AI advisor's cost estimates know the current Claude models. Cache reads
  on Claude Sonnet 5.5 were priced twice too high, and a prompt over 100,000
  tokens to Claude Haiku 5.5 five times too low.
- On the web pages, small labels are a little larger, the filters on the front
  page are easier to tap, and a long list of findings has links back up.

## 0.3.8 (2026-12-24)

- The installer refuses a download redirected to an address that isn't HTTPS.
  The release files it downloads were, and still are, checked against the
  release's signature before any of them is used.
- When a download fails, the installer gives the reason on one short line of
  plain text.
- The install line and the Linode StackScript follow a redirect only to an
  HTTPS address. What they download was, and still is, checked before it's
  used.
- The tables on the web pages (Activity, Checks, the servers and people under
  Manage, and threat updates) keep their columns readable when one row holds
  a long path or name. It used to squeeze the dates onto five lines and push
  the last column out of sight.

## 0.3.7 (2026-12-23)

- More of the commands run through a web shell are found. A command was
  missed when punctuation came straight after it (`id; ls`, `whoami|cat`),
  and, on Ubuntu 24.04 and other systems with glibc 2.38 or newer, when it
  was run through PHP's `exec()`, `system()` or `shell_exec()`, unless the
  audit log showed the command's own start. A site of your own that runs
  `hostname`, `uname` or `ps` that way now gets a high finding on those
  systems, as it already did on older ones.

## 0.3.6 (2026-12-22)

- A log rotated or rewritten since the previous check is no longer reported
  as truncated when the new file happens to be given the old one's inode
  number. The check now also reads when each log file was created, which
  tells a new file from one cut short.
- An emptied, deleted or replaced log is explained by log rotation only when
  a rotated copy is the old log, whole. An older copy no longer explains it,
  nor does a file that was given the old log's inode number, where the
  server's filesystem keeps creation times.
- An important log (such as `auth.log` or `wtmp`) copied and then emptied in
  place since the previous check is a minor finding that names the copy.
  Some log rotation works that way (`copytruncate`), and so can someone
  clearing a log.

## 0.3.5 (2026-12-21)

- In the web interface, messages that say how something went ("Saved.", a
  changed password, a deletion, threat updates, an update's progress) are
  boxed notices instead of plain text, with a green one when what was asked
  for was done.
- Actions that used to send you back to a page without a word now say what
  they did: adding, changing or removing a server, changing someone's access
  or removing them, setting or stopping the daily check, first setup's steps,
  stopping a threat update or putting it back, accepting a baseline, and
  deciding on a proposed rule. Something under way, such as a running check or
  an update being fetched, has a blue notice of its own.
- After an update request is taken back, the Updates page no longer says the
  update service was asked to install it.

## 0.3.4 (2026-12-20)

- A script in a Composer package is also timed against Composer's record
  of its packages, `vendor/composer/installed.php`. Composer rewrites
  `vendor/autoload.php` only when it changes, so after a package update
  the package's scripts looked backdated again. A script changed after
  Composer last wrote both still counts.

## 0.3.3 (2026-12-20)

- Low findings together add at most a tripling to the odds of compromise.
  Several ordinary weak findings from different checks (a mistyped sudo
  password, a login at an odd hour, a busy interface) no longer take a clean
  server to Elevated on their own; they still add to any stronger finding.
- A new chain, `data-gathered-sent`: a large archive in a scratch place and
  a transfer tool talking to a public address, by one account within 24
  hours, add a ×5 bonus. A large archive's finding now names its owner and
  when it last changed. A whitelist rule that names an account for
  `net.transfer` without a variant now also covers that account's archives.
- A transfer tool's finding counts from its start until the collection, and
  an `scp`, `sftp` or `rsync` whose `ssh` holds the connection is reported
  as itself.
- A backdated script in a Composer package (`vendor/<vendor>/<package>/`,
  in an application with `vendor/autoload.php`) is information: Composer
  unpacks packages with their own dates.
- The account this tool's setup made for it, created within a day before
  a server's first check, is information at that check, not a medium
  finding: it is the guided setup's own `useradd`.
- Behind a router, the tool's own SSH login is recognised by its key:
  the one accepted login with exactly the key it used, in the session's
  window. Two such logins, or none, and nothing is marked, as before.
- The `base` profile applies to every host, as the widest layer of its
  whitelist, without a file naming it. `checker config set base_profile
  off` turns it off; any layer can `disable` one of its rules. `checker
  whitelist stale` leaves its rules out.
- PHP-FPM's JIT buffer is told from the server's own PHP settings. Its
  code in shared memory is info, not medium, when PHP's settings make the
  buffer (`opcache.jit=off` still does) and FFI is closed to scripts
  everywhere on the host, and only for the PHP-FPM master the system
  started and its workers. The `base` profile's PHP-FPM rule is gone: it
  also let through code a script maps through FFI.

## 0.3.2 (2026-12-20)

- **Connect this server works for a server signing in with an SSH agent.** Paste the public half
  of the agent's key, and the setup commands are made for it, with its fingerprint shown. A key
  file with a passphrase says why it gets no commands (no unattended check can type one) and
  suggests this machine's own key first, or an agent.
- **Connect this server is never silent.** A server the setup commands can't be made for, such as
  one that logs in with a password or a key file with a passphrase, still shows Connect this
  server, saying why and what to change, above asking the server for its key.
- **Connect this server has commands for a new account whose sudo needs a password.** They
  ask for the password on the server, twice, before making anything, and set it without it
  ever being on a command line. It's typed back on the server's page with what the commands
  printed, then kept on this machine or not, as chosen. Its sudo rule allows only Python. Every
  set-up in Add a server now has its commands.
- **A new account is called compromise-checker unless you name it.** Arch Linux already has a
  `scanner` group, so the old name couldn't be made there. Servers already added keep their
  account's name, and the setup commands now stop first when a group of the name exists.
- **Connect this server has commands for an existing account and for root.** They add this
  machine's key beside the account's other keys, and change nothing if the account isn't there,
  can't run Python through sudo, or (for root) may not sign in over SSH. Taking them away removes
  only that key. A server's new "Its account" setting (made by the setup commands, or already on
  the server) says which commands its page shows; Add a server fills it in from the choice. The
  security and privacy policy (§6) now says that, for an existing account whose sudo needs a
  password, the key can't be limited to one program.
- **Connect this server asks where the key may sign in from first.** Step 1 of 2 fills in this
  machine's address as the server will see it, from the system's routing (a server given by name
  is looked up first, as a check would), and takes one address or a range (198.51.100.7/24 now means 198.51.100.0/24). It says
  exactly which forms are accepted, and From any address is there, marked not recommended. On a
  machine behind a router, Find it for me asks api.ipify.org once, only when pressed (security
  and privacy policy §10). Step 2 is the commands, with the chosen address and a Change link.
- **A server password can now be saved, so scheduled checks can run (a change to the security and
  privacy policy, §6).** It's kept in a file only the tool's account can read, beside this
  machine's key, for one account at one address and port, and deleted when its server is removed
  or moves. The server's page saves or changes it. Before, the policy said passwords were never
  stored.
- **Add a server asks which set-up fits the server first.** Four choices, each its name and one
  sentence, with what it's good for and what it costs folded under More about this choice: a new
  account for this tool with sudo and no password (recommended), a new account that needs a
  password for sudo, an existing account that needs one, or signing in as root. Then a short form
  asks only for what that choice leaves open, with this machine's key. Help compares the four, and
  says why the password choices aren't safer. The full form is still there, under Set every
  detail yourself.

## 0.3.1 (2026-12-19)

- **The password is asked for once, on a page of its own, and lasts three minutes.** No form has
  password or code boxes now. An action that needs them, outside the three minutes since they were
  last given, opens a Confirm it's you page that says what it's for, asks for the password (and a
  code with two-factor on), then does what was asked. Signing in counts. Adding a server and
  connecting it take one password and code. Changing your password outside the three minutes asks
  for the current one first, then you type the new one: a new password never goes into a page.
- **A new server is connected from its own page in three steps.** Its page shows Connect this
  server: copy the setup commands, paste them on the server, paste back what they print. The
  commands now end by printing the server's fingerprints, and pasting them back confirms its key in
  the same step. If the output is lost, or the server was set up already, the box gives the one
  command that prints them.
- **The setup page's Python note names Arch Linux and Omarchy.**

## 0.3.0 (2026-12-19)

- **Arch Linux and Omarchy servers can be checked.** A machine whose `os-release` says it's Arch, or
  of Arch's family, is read with pacman's own records: every package's files against what pacman
  installed, the packages themselves against Arch's and Omarchy's signatures (their keys pinned in
  the tool), pacman's hooks, repositories, repository order, signature levels, keyring and log. A
  package that doesn't check out is a finding; packages built locally or from the AUR are listed,
  a new one said apart, and one named like a package in Omarchy's repository is medium (A.1 to A.5b
  of `plans/arch-omarchy-plan-2026-12-17.md`).
- **A desktop's start-up places are start-up files.** Hyprland's configuration, where Omarchy's Lua
  loads from, Omarchy's hooks, the session's environment, desktop sessions and display managers'
  settings are read as start-up files, so a change there is a finding (A.5c).
- **`/etc/skel` is read as a home is,** its start-up files hashed, so a new account's copies of them
  count into one low finding, not one each.
- **`pam_exec` lines as their signed package ships them are information,** not a warning.
- **The tool installs on Omarchy,** usually someone's own computer, so the install there is
  different. It says first what holding the servers' keys on this computer means and goes on only
  on a typed yes; shows pacman's command before installing Python and the PDF libraries; answers
  only on this computer; leaves the firewall, updates, SSH and sleep as they are; adds Compromise
  Checker to Omarchy's menu; and adds a pacman hook that builds the tool again when Omarchy
  updates Python. Plain Arch isn't supported as a machine for the tool (O.1;
  [installing on Omarchy](docs/install.md#on-omarchy)).
- **Dependencies:** anthropic 2.23.0, asgiref 3.14.0, asyncssh 2.25.0, jiter 0.21.0,
  opentelemetry-api 1.46.2, PyYAML 6.0.5. asyncssh 2.25.0 turns SHA-1 RSA signatures off unless
  asked for, as OpenSSH does; the tool's own key is Ed25519.

## 0.2.0 (2026-12-13)

- **A Help page.** Short answers on setting up a server for checks, confirming it's really your
  server, what the estimate means, how long evidence is kept, and getting back in. It's linked
  from the footer (under More on a phone) and from each page where its topic comes up, and it
  opens before signing in, since getting back in is one of its topics (U.9-1).
- **The server form in three groups.** Adding a server and its settings group the fields as
  Connection, Authentication and Administrator access; the key file and where the password
  comes from sit in folds that open when they're in use, hold a value or have something to fix
  (U.9-2).
- **First setup's steps in three parts.** Each step still to do says what you need, what to do
  and what happens next; the longer explanations are in folds under it (U.9-3).
- **Long names keep to the page.** A server or group name with nowhere to break no longer
  pushes pages sideways on a phone, and Known threats no longer scrolls sideways at 640 pixels.
  Every page fits at 320 pixels wide, or at 400% zoom (U.10-2).
- **Pages are easier to tell apart.** A server's page title says which view it is, and a check's
  says what it checked and when it started, to the second (U.10-2).
- **Screen readers say what came from the server.** Text in a shaded box came from a server,
  and an intruder could have written it; a screen reader now hears "From the server:" before it.
  The words don't show on screen and aren't copied with the text.
- **The web pages are easier to use with a keyboard and a screen reader.** A "Skip to main
  content" link comes first on every page; every page has its own title; the tables name
  themselves, their columns and their rows, and can be scrolled from the keyboard; Sign-in
  security's headings nest properly; small labels are a little larger; and recovery codes are
  never split across lines (U.1 of `plans/ui-polish-plan-2026-12-12.md`).
- **The web pages' forms and notices are clearer.** Remove and delete buttons are red; a field's
  hint is read as its description, so its name stays short; errors, warnings and information
  look different, each with its own mark, and only errors interrupt a screen reader; optional
  fields say so; and with two-factor sign-in on, a password manager may fill in the password an
  action asks for again, since the code from your phone is also needed (U.2a of
  `plans/ui-polish-plan-2026-12-12.md`).
- **The server forms say what's wrong field by field.** Adding a server and changing its settings
  list their problems at the top, each linking to its field, which shows its own error and is
  marked invalid for screen readers; what you typed stays. A wrong password to confirm brings
  the form back with what you typed, instead of a page of its own (U.2b of
  `plans/ui-polish-plan-2026-12-12.md`).
- **The other Manage forms do the same.** Settings, first setup, the daily check, deleting
  evidence, people, threat updates, updates, whitelist rules and baselines, the evidence key,
  preparing a server and confirming its key list what's wrong above the form that was sent and
  say it beside each field. Settings list every problem at once, and a wrong password brings
  each form back with what you typed (U.2b-2). A baseline or whitelist rule whose effect changed
  since the page opened isn't offered again from that page: it takes opening the page again,
  and looking, to decide it.
- **A running check says how far it has got.** Its page sums it up above the output: its state, how
  long it has taken, how many servers are done and its last step, from progress lines the check now
  prints as it goes. The page updates every 30 seconds where it used to reload every 3, landing at
  the newest output, and each person can choose their own rate, kept with their account, or update
  only when they press Refresh; the time of the last update shows beside Refresh. Stop is in the
  danger style, with a line saying what's collected is kept.
- **Evidence that's easier to read.** Each excerpt has a short header with its source, its time
  to the second and its finding's number, and its text is at body size. A long line scrolls
  sideways in its own box, which can be reached by keyboard and is shaded at an edge with more
  to see; "Wrap long lines" wraps them instead, breaking at spaces and slashes first, and the
  page's links keep the choice. The text itself is unchanged.
- **What happened, in order.** A server's page opens on the steps behind its findings in the
  order they happened, each to the second (finer where the log gives it), with the time since
  the step before, its log, and the finding it led to. A switch at the top goes to the findings
  and their evidence; a finding drawn from the logs links back to its first step. A server with
  no step tied to a finding rated above For information opens on its findings, and its steps and
  known threats' dates stay a switch away. A finding about a change, with no logged time of its
  own, sits between the two checks it fell between; anything else this check saw with no time of
  its own is at the end, as seen at this check; and a step that's part of a pattern says so.
- **A list of the findings, and filters.** A server's page with four or more findings lists them
  at the top, each linking to it. One with more than 15 can be narrowed by rating, by section or
  to what's new since the last check.
- **The evidence is on the server's page.** Each finding shows the excerpts it rests on, with
  their source and time, the rule hiding each hidden finding, and the collection's fingerprints
  and record of custody. The evidence page's address goes to the server's findings, so old links
  still work.
- **Findings from one check share a card.** On a server's page, findings from the same check,
  kind and rating are one card: the explanation and advice once, then a row per finding with its
  F-number and a link to its evidence. A finding that's part of a pattern with others says which
  findings it's linked with.
- **One name for each result.** "Strong signs of a break-in", "Signs of a break-in", "Some
  warning signs" and "No strong signs of a break-in" are used whole on the pages, and the report
  prints them beside the band ("Elevated: some warning signs"). A finding's own rating, Very
  serious down to For information, is labelled as rating the finding, and the findings section
  that shared a band's name is now "Possible signs of a break-in" (U.4-2).
- **The estimate is labelled as the model's.** A server's page leads with its verdict; the
  number sits in a "Model estimate" panel with when it was checked, how much of the server the
  check saw, and what the estimate means. An old check, or one the tool judges partial, is said
  under the verdict, on the page and in the list of servers (U.4-1).
- **An alert strip under the top bar.** While any server shows strong signs or signs of a
  break-in, every other page says so in a red strip that links to it, or to the list of them
  (U.3-3).
- **A tidier Servers page.** Servers no longer checked have their own filter, so the answer at
  the top and "All" count the same servers. The counts at the top are the filter by result,
  without a second set of buttons. On a phone the answer, one button and the counts come first,
  and large text no longer runs off the screen (U.3-2).
- **A one-row top bar on phones.** Servers and Checks stay in the bar, and the other pages are
  under "More", so the page with your servers' results is always one tap away (U.3-1).
- **The sign-in forms do the same.** Signing in, the two-factor code, setting up two-factor, the
  first account, accepting an invitation and changing your password say what's wrong beside each
  box. A refused sign-in still doesn't say whether the username or the password was wrong, and a
  typed password is never sent back (U.2b-3).

## 0.1.18 (2026-12-12)

- **The outside port scan says when it couldn't reach an address, and finds a server's own
  addresses behind a forward.** An address the tool couldn't connect to, such as every
  server's IPv6 address when the tool's machine has no IPv6 route, was named as not showing
  the server's trusted SSH host key, as if something else had answered there. The coverage now
  says the tool couldn't reach it. And when a server is logged in to through a forward to
  another port (a NAT box's 2222 to the server's 22), the server's own addresses are tried at
  22 when the login port doesn't answer there, so they can be scanned too (#359).

## 0.1.17 (2026-12-11)

- **A listening port the server hides from its own tables is found, from outside.** Before
  each check, the controller tries every TCP port of the server: the address it logs in to,
  and the server's other public ones, IPv4 and IPv6, from its last check, when they answer
  with the server's own trusted SSH host key, so a server can't point the scan at another
  machine. It opens a connection and closes it at once, sending nothing, and tries the ports
  that answered again after the check. A port that answered both times, at one of the
  server's own addresses, with no listening socket for it in the server's tables and no
  firewall rule or load balancer answering for it, is a critical finding
  (`net.hidden_listener`), as a hidden process is: a rootkit hides a backdoor's listener the
  way it hides a process. The scan is on unless turned off for a server (in its settings on
  the web page, `checker hosts port-scan NAME off`, or `hosts add --no-port-scan`), since a
  scan can set off an intrusion detection system on the way. It adds up to a few minutes to
  each server's check, and its results are kept, encrypted, with the check's record. The
  collector now also reads the server's own addresses, and the services of the kernel's load
  balancer (IPVS). The scan touches the SSH port once an address, so that fail2ban's
  aggressive sshd filter won't count the scan toward banning the machine it runs on. Before
  the scan it tries a few ports at an address set aside for documentation, which nothing can
  answer at: if something does, a transparent proxy near the controller is answering for
  every address, and the check says so instead of comparing.

## 0.1.16 (2026-12-11)

- **Each finding names the MITRE ATT&CK techniques it is evidence of.** The
  JSON report has a new `attack` field on findings: technique IDs from ATT&CK
  Enterprise v20.1, such as `T1098.004` for a new authorized SSH key, so a
  SIEM or ticket can group findings the way other security tools do. Hygiene
  and informational findings have none, and the IDs play no part in scores.
  To give each finding the right ones, some checks report more kinds of
  finding (`variant`): existing whitelist rules match as before. The HTML
  and PDF reports name each finding's techniques, and the web interface links
  them to MITRE's pages. A threat pack can name techniques too, for its
  threat and its own detections; a pack that does needs this version.
- **Downloads and the installer never go below TLS 1.2, and use TLS 1.3
  wherever the other end has it.** The installer now refuses anything older
  than 1.2 when it downloads a release or reads the web server's
  certificate, even on Python 3.9, whose own defaults leave that to the
  system. The install line and the Linode StackScript pass `--tlsv1.2` to
  curl. Pack pulling, which already got 1.2 from Python 3.12, sets the same
  minimum itself. GitHub, where releases and packs come from, answers in
  TLS 1.3, so that is what these connections use.
- **A release manifest nested very deeply is refused like any other that
  can't be read.** On Python 3.12 and 3.13 it stopped the update with an
  unexpected error instead. Only a manifest signed by the release key is
  read at all, so this was never open to anyone else.
- **Package data that doesn't read is refused cleanly in more places.**
  A vault listing or a signed list with a number of thousands of digits, a
  size written in digits other than 0 to 9, a Launchpad answer of the wrong
  shape, and a `.deb` with a broken sparse-file entry each ended a package's
  check with an unexpected error, reported as "couldn't check it". Each is
  now passed over or refused like anything else the reader can't take.
- **A `.deb` is read as dpkg-deb writes one, and no wider.** A package whose
  data archive holds a sparse file, an archive-wide tar header, a name
  longer than a path may be (4,096 bytes), or more than 1 MiB of extended
  headers in all is refused. So is one that ends at a header that doesn't
  read, where the files after it went unlisted before. Python reads each
  of these whole before the checker sees the file it belongs to, and they
  could cost 15 to 34 times the archive in memory, or hours of hashing
  zeros. dpkg-deb writes none of them: 244 packages from Ubuntu 24.04,
  56,522 tar entries, read the same as before. A `.deb` is read only
  after its hash matched the distribution's signed package list, so each
  took a package the distribution itself signed. A run of hundreds of
  long-name headers, which ended the check with an unexpected error, is
  refused too.
- **Only xz is unpacked as xz, within a memory limit.** The reader also took
  the old `.lzma` format, and either format's header can ask the decoder
  to set aside a dictionary of gigabytes. Now a stream that isn't xz, or
  that needs more than 256 MiB to unpack, is refused. Package data is unpacked only
  after its hash matched a signed list or a signed header.
- **A whitelist file that can't be read says so, with its name, in three
  more cases.** A list used as a key, a value that doesn't fit its YAML
  tag (`!!bool maybe`, `!!int ''`), and a file nested hundreds deep each ended
  `checker whitelist test` and an analysis with an unexpected error. A
  file with hundreds of mistakes took minutes to refuse; now it takes
  about a second, and the message lists the first fifty and counts the
  rest.

## 0.1.15 (2026-12-06)

- **Each host's analysis has a time limit.** It runs in a process of its own
  and is stopped after 15 minutes (`analysis.minutes_per_host`, 1 to 60), so
  a collection made to take hours to read holds up only its own host. A
  stopped analysis has its own status and alert, with no band, and that
  collection is left out of later comparisons. A scheduled run starts no
  analysis once it is 3 hours old, so its report and notification always go
  out.

## 0.1.14 (2026-12-06)

- **Long lines no longer stall an analysis or a collection.** Lines built for
  it, in a server's logs, configuration files or command output, made some of
  the patterns that read them take minutes to hours: the sudo and kernel log
  rules, settings read from PHP, web server, Exim and sshd configuration, and
  in the collector the web server log directives and sudoers rules. Each now
  reads a line once, with the same results as before, and a test times every
  pattern over long lines. See advisory GHSA-385g-frwq-wq4j.
- **An odd nft JSON line no longer leaves the firewall rules unread.** A
  server whose root account was taken over could send nft JSON the
  controller couldn't read, and the network module's firewall rules and
  fail2ban chains then went unread. Such an object is now kept as a line not
  read, and the report shows the firewall output as odd. See advisory
  GHSA-jg55-443r-wj9p.

## 0.1.13 (2026-12-05)

- **One log line no longer costs the lines around it.** A line anyone on a
  server can write (an SSH port or a process id of thousands of digits, a
  journal entry whose program name isn't text) made the controller drop the
  whole log file or journal it was in, logins before it included. Such
  numbers and names are now read, and a line that still can't be read is
  skipped alone and listed in the coverage. Stored analyses are redone. See
  advisory GHSA-6crw-9x4p-h2r5.

## 0.1.12 (2026-12-05)

- **A collection's values are read as the collector sends them.** A server
  whose root account was taken over could send a collection whose values
  were of another type than the collector writes (an account's name as a
  number, say), which stopped that server's analysis or made some of its
  checks fail. The analysis now sets aside a record or file of that kind,
  marks what it fed as incomplete and lists it in the report's coverage;
  something it still can't read is listed the same way instead of stopping
  the rest; and the collection's start and end times must carry their time
  zone. Stored analyses are redone. See advisory GHSA-96cr-658g-hm2c.

## 0.1.11 (2026-12-05)

- **Each server's collection is read in a process of its own.** A server
  whose root account was taken over could send a collection that was slow
  to read, holding up the other servers collected in the same run. The
  controller now reads, checks and encrypts each server's collection in a
  separate process with its own memory limit, so one server can no longer
  hold up another; a collection whose reader fails is recorded as broken,
  and `checker bundle verify` says so. Stopping a run leaves each server's
  bundle sealed as far as it got. Numbers in a collection are limited to
  20 digits. See advisory GHSA-rxrq-m72j-wm7v.

## 0.1.10 (2026-12-05)

- **A server's collection is read within firm limits.** A server whose
  root account was taken over could send a collection that made its own
  collection fail or go unrecorded, or that slowed other servers in the
  same run. The controller now treats as broken a collection whose lines
  nest more than 100 levels deep, hold more than 100,000 objects or lists,
  or aren't UTF-8; keeps only bounded text from each source in a bundle's
  summary; reads each server's collection off the thread every server
  shares; and always records a bundle, as broken if it must. See advisory
  GHSA-fx89-rw83-qx2q.
- **A server's text is escaped in the terminal.** `checker bundle show`
  and `checker collect` print control characters, direction marks and
  similar from a server as escapes.

## 0.1.9 (2026-11-30)

- **No false alarm from fail2ban after a reboot.** fail2ban makes its
  firewall table only when it first blocks an address, so after a reboot
  the table's absence read as removed firewall rules (medium). It is now
  informational when fail2ban is running, came back with the boot, and
  both its own log and its record of blocked addresses show no block
  since. Anything less keeps the medium.
- **Rules fail2ban doesn't write, in its chains.** fail2ban's chains are
  summarised, not compared, since fail2ban rewrites them all the time. A
  rule in one that fail2ban never writes (an accept, a jump elsewhere, a
  mark, NAT, a return or goto that skips its bans) is now reported
  (medium) whenever it is there, and the chains' own settings (hook,
  priority, policy) and fail2ban's nftables rule are compared.

## 0.1.8 (2026-11-30)

- **Deploy day.** An operator's notice for planned work can name the
  accounts it will make, and a one-off maintenance window over the work
  between two collections makes that work's medium and low findings
  informational, still listed. Highs and chains still count. Proven on
  throwaway Ubuntu 24.04 and Rocky 9 servers: an ordinary deploy reads Low
  with notice, and Low after a new baseline.
- **Fewer false alarms after updates.** Config and start-up files are
  checked against the distribution's signed packages, authselect's files
  included, so a routine update is one low finding. Also one low finding
  each: `/etc/resolv.conf` rewritten with the same settings, an empty
  accepting firewall chain, a new account's copies of `/etc/skel`, and a
  file's mode put back to its package's own.
- **More of what a login reads.** `~/.bash_aliases`, `~/.bashrc.d`, the
  homes' `bin` folders (a file named like `sudo` or `ssh` there is high),
  and PAM's vendor folders `/usr/lib/pam.d` and `/usr/etc/pam.d`. After
  upgrading, accept a new baseline: until then the vendor folders are
  listed, not compared.
- **PAM.** A new PAM file whose lines only include the system's own stacks
  is one medium finding. A PAM file added or relinked as a link, and one
  the collector wouldn't follow, are reported.
- **Logs.** One line that the journal and syslog time either side of a
  second is one event (#256), and a change the baseline logged is
  recognised from another log too (#253).
- The calibration run now covers a deploy day.

## 0.1.7 (2026-11-27)

- Application checks: packs can now judge applications installed as plain
  folders (such as REDCap), each install on its own, with cross-version fix
  rules and a "can't judge" outcome where the tool can't be sure.
- Busy web roots still get an answer: the collector walks version folders
  first, level by level, and reports when it couldn't see everything.

## 0.1.6 (2026-11-22) and earlier

- Seven pre-releases, 0.1.0 to 0.1.6, between 2026-11-05 and 2026-11-22.
- Features added along the way: server profiles, whitelists and maintenance
  windows, encrypted storage with chain of custody, PDF and web reports,
  scheduling, threat packs with signed keys, the optional AI advisor, and the
  install-and-update machinery.
- See each release's notes for the specifics.
