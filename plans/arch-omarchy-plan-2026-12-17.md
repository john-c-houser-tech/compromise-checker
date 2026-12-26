# Arch Linux and Omarchy (2026-12-17)

Draft 2: every decision settled (2026-12-17). John asked for Omarchy support in both directions (2026-12-17): as a machine the checker
inspects, and as a machine the checker is installed on. For inspecting, the whole Arch family is
supported, Omarchy among it; for installing, an install made for Omarchy. The decisions are at the end.

## What Omarchy is, from a machine running it

Facts from an Omarchy 4.6.1 laptop on 2026-12-17:

- `/etc/os-release` says `ID=omarchy`, `ID_LIKE=arch`, `VERSION_ID="4.6.1"`. Underneath it is Arch
  Linux, a rolling distribution: packages move continuously, and the version number is Omarchy's
  own, for its configuration and its own packages.
- Packages come from pacman, with Arch's `core`, `extra` and `multilib` repositories and Omarchy's own
  `[omarchy]` repository (`https://pkgs.omarchy.org/stable/$arch`, about 470 packages, including the
  kernel `linux-omarchy`). `SigLevel = Required`: every package is signed. Arch's keys come in
  `archlinux-keyring`, Omarchy's in `omarchy-keyring`.
- Packages that aren't in any configured repository ("foreign" packages, usually from the AUR) can be
  installed too. The laptop has 4.
- pacman's local database, `/var/lib/pacman/local/NAME-VERSION/`, holds each package's `desc` (name,
  version, packager, validation), `files` (its paths, and which are backed-up configuration files),
  and `mtree`: a gzipped list of every file with its type, mode, owner, size and SHA-256. That is
  enough for an rpm-style check of every packaged file on the machine.
- Arch's archive (`archive.archlinux.org/packages/`) keeps every version of every package with its
  `.sig`. Omarchy's repository served a package version upgraded away from days earlier; how long it
  keeps old versions isn't published.
- pacman runs hooks as root on every transaction, from `/etc/pacman.d/hooks/` and
  `/usr/share/libalpm/hooks/`. Package history is in `/var/log/pacman.log`.
- Logs: journald only. There is no `/var/log/secure` or `/var/log/auth.log`.
- PAM: Arch's own layout (`system-auth`, `system-login`, from the `pambase` package), no authselect.
- Firewall: `ufw` over nftables. sudo is the ordinary `sudo` package. Python 3.14 from pacman.
- It is a desktop: Hyprland, a display manager, user programs, browser profiles, autostart entries
  in the user's configuration.

## Inspecting the Arch family

A checked machine is in the Arch family when its `os-release` says `ID=arch`, or `arch` is in
`ID_LIKE`. Omarchy is the one tested by name; other derivatives (EndeavourOS, Manjaro) would get the
checks but be reported as "not tested". Arch is rolling, so there are no releases to list: what is
supported is "kept up to date", and a machine whose packages are far behind is told so.

What changes, by part:

- **Collector.** Read pacman's local database: the package list, each file's expected type, mode,
  owner and SHA-256 from `mtree`, backed-up configuration files from `files`. Check files against it
  as rpm's checks do now (same limits, same refusals). Package history from `pacman.log`. pacman's
  hook folders, `pacman.conf` and its `Include`s as configuration that runs code. The collector stays
  stdlib-only and Python 3.9-compatible; `mtree` is gzip, which the standard library reads.
- **Off-server verification (#189's design).** pacman's database is root-writable, so, as for rpm and
  dpkg, a changed file is judged against the signed package itself: download the exact version
  (a mirror, then Arch's archive), check its `.sig` with `gpgv` against keys the checker ships, and
  read the package's own `.MTREE` and files. `.pkg.tar.zst` needs zstd, which the controller already
  has. Omarchy's packages are checked against Omarchy's key from its own repository; when a version
  is no longer served, those files are "not checked" with a coverage note.
- **Foreign packages** can't be checked against anything signed. They are listed, and their files
  counted as not checked (decision 3).
- **Which repository a package came from.** pacman installs a name from the first repository in
  `pacman.conf` that has it, and on Omarchy `[omarchy]` comes first: 136 names on the laptop are in
  both Omarchy's repository and Arch's (chromium, firefox, expat among them), and Omarchy's build is
  the one installed. So the checker follows `pacman.conf`'s order, and matches each installed package
  to the repository whose package is the same build (version, build date, packager), so an Omarchy
  build is never judged against Arch's. Locally built packages, AUR ones among them, are recorded
  with `VALIDATION: none` where repository packages say `pgp`. A local build under a name that
  Omarchy's repository provides is a finding of its own, since Omarchy's package should have
  priority there (John, 2026-12-17). A repository added above `[omarchy]`, or a change in the
  order, is a finding too: the first repository decides what every update installs. Omarchy is
  working towards dropping the AUR; as it does, the foreign packages simply become fewer.
- **Logs.** Logins, sudo and SSH come from the journal, which the collector already reads
  (`auth_journal`); nothing assumes a file log is there.
- **Persistence.** pacman hooks, plus the places a desktop starts programs from (decision 2).
- **PAM.** Arch's files are package-owned and checked like the others; no authselect handling.
- **Threat packs.** Fixed versions for Arch from its package archive, added to packs where a threat
  applies (decision 4). Omarchy's own packages have no such archive.
- **Scanner account.** The same read-only sudo rule; `docs/scanner-account.md` gains Arch's steps
  (the account, its key and a `/etc/sudoers.d` file, as on the others).
- **Golden cases and tests.** The collector's tests run in CI in the `archlinux` container image, as
  they do in Rocky and Ubuntu images. Golden cases from a real Arch machine and an Omarchy machine.

## Installing on Omarchy

Today the tool wants "a machine of its own", since it holds keys that act as an administrator on every
server it checks, and the installer looks for other use and stops unless told to go on. An Omarchy
machine is usually someone's own computer, so an install there is a different shape (decision 5):

- Installed from pacman's Python into the tool's own folder, as now, with the same signed release and
  hashed dependency list. The release's wheel and `requirements.lock` don't change.
- The web interface answers only on the machine itself, and the installer offers no web address.
- A desktop entry (Omarchy's menu) that opens the tool's page.
- The installer's checks for other use are replaced by a plain statement of what an install on a
  personal machine means for the keys it holds, and what to do about it.

## Testing and proof

- CI: collector tests in `archlinux:latest`; controller tests for pacman's formats and the off-server
  check with recorded packages and signatures.
- Live proof on a throwaway Arch Linode (Linode offers an Arch image): the read-only proof, the
  off-server check, and a deploy-day style routine update, as the other families had. John starts
  Linodes.
- Omarchy: there's no Omarchy image on Linode. Omarchy installs on top of Arch, so the proof runs on
  an Arch Linode turned into Omarchy the way Omarchy's ISO does it (decision 6), and the install
  ends on John's laptop.

## Decisions

1. **Which Omarchy versions.** Settled: the whole 4 series, tested on the newest (John, 2026-12-17).
   John named 4 and 4.5; the laptop runs 4.6.1. Recommended: the 4 series,
   tested on the newest (4.6.1 today), since Omarchy and Arch move together and an older 4.x is an
   Arch machine that isn't kept up to date.
2. **Desktop persistence places.** Settled: watch them, on Arch-family machines (John, 2026-12-17).
   Read `~/.config/autostart`, Hyprland's configuration (in Omarchy 4 it is Lua, `~/.config/hypr/*.lua`,
   and a Lua file or a key binding can run any command, so each file is a start-up place; Omarchy's
   defaults in `/usr/share/omarchy` are the `omarchy` package's and checked as package files), systemd
   user units, the display manager's session files, and an `OMARCHY_PATH` set in the user's
   environment (it moves where Omarchy's defaults are loaded from). The first check is the baseline;
   after it a new or changed one is medium, like a new system service, and can be marked expected.
   Browser extensions, the programs people install in their homes and their documents stay out of
   scope.
3. **Foreign (AUR) packages.** Settled: as recommended (John, 2026-12-17). Every foreign package is
   listed with its version, and its files show as "checked on the machine only" in the coverage
   section: pacman's own SHA-256s still catch a changed file, but nothing signed backs them, so a root
   intruder who rewrote a file and its record would go unseen. A foreign package new since the
   baseline is a low finding; those there at the baseline are only listed. A local build under a name
   Omarchy's repository provides is medium, since an unsigned package replaced a signed one.
4. **Threat packs for Arch.** Settled: as recommended (John, 2026-12-17). A pack's detections and
   applications apply to Arch-family machines from the first release that checks them. The pack format
   gains an `arch` release (one, since Arch is rolling), pacman's version comparison and Arch's
   repositories (`core`, `extra`, `multilib`, `omarchy`) in that same release; a checker too old for
   it refuses a pack that uses it, so Arch entries go into packs once installs can read them, or into
   packs that already need a newer checker. Arch's affected and fixed versions come from its security
   tracker, which the pack drafter gains as a source, added when a new or updated pack's threat
   touches Arch packages. Omarchy's own builds have no tracker, so they are "can't judge" (the rule
   for builds from an unlisted repository) unless a pack names the `omarchy` repository.
   **Changed (John, 2026-12-25):** the fixed versions come from Arch's package archive, not its
   tracker. The tracker was down, and an archived copy from August had one CVE from 2026 and none
   from the live packs. The drafter proposes the first Arch build that reaches the upstream version
   that fixed the threat, and a person confirms it, as for the Sury and Remi builds. A server with an
   older build that Arch patched then reads vulnerable until the fix is written by hand.
5. **Installing on someone's own computer.** Settled: as recommended (John, 2026-12-17). The Omarchy
   install checks the release's signature as now; in place of the check for other use it shows what
   holding the servers' administrator keys on this computer means and what helps (disk encryption,
   which Omarchy sets up, a screen lock, keeping it updated), and goes on when confirmed. It installs
   Python and the PDF libraries with pacman, showing the command first; makes the same
   `compromise-checker` system account, so programs running as the person can't read the keys without
   root; installs in `/opt/compromise-checker`; and runs the web interface as a service on the machine
   only, with no web address. It leaves the firewall, updates, SSH and sleep as they are (a check
   missed while asleep runs on waking, as now), adds an entry to Omarchy's menu that opens the tool's
   page, and gives the one-time link for the first account. Updates come from the tool's Updates page.
   A per-user install in the home folder was the alternative, turned down: anything running as the
   person could read the keys.
6. **Where it is proven.** Settled: as recommended (John, 2026-12-17). The Arch checks on a throwaway
   Arch Linode; the Omarchy checks and the Omarchy install on an Arch Linode turned into Omarchy by
   Omarchy's own setup steps (no screen, but Omarchy's repository and packages, its Lua
   configuration, autostart entries, user units and the AUR helper are all there); then one install on
   John's own laptop, the one he keeps, for the menu entry and the page on a real desktop. John starts
   each Linode run (a 1Password prompt), and a run stops at the usual $5.

## Steps (one pull request each, after the decisions)

- **A.1** The family: `os-release` detection, the scanner-account steps, CI's `archlinux` image.
- **A.2** The collector reads pacman's database and checks files against it; package history, hooks.
- **A.1's family is os-release's word**, which a hostile machine writes. A.2 and A.3 don't choose
  which package records to trust by it: they check it against the package databases the collector
  found (rpm, dpkg, pacman), and a mismatch, such as `ID=ubuntu` on a machine with pacman's
  database, is reported (A.1's review, 2026-12-17).
- **A.3** The controller's checks for Arch: packages, hooks, PAM, logs from the journal (done: #415–#417).
- **A.4** Off-server verification for pacman packages, Arch's and Omarchy's keys. In two parts:
  A.4a, the download and signature check (the keys pacman trusts, made by `scripts/pacman_keys.py`;
  the installed build picked out by its build date); A.4b, the checks using it.
- **A.5** Desktop persistence places (decision 2) and foreign packages (decision 3). In three parts:
  A.5a, foreign packages listed and a new one a low finding, and a signed package replaced by a
  foreign one under the same name a medium one (review of #420: decision 3's reason, "an unsigned
  package replaced a signed one", holds for Arch's packages too); A.5b, a local build under a name
  Omarchy's repository provides (its package list fetched by the controller: the collector can't
  read the zstd sync database, and Omarchy's isn't signed), medium whenever it was installed,
  kept with the signed-package results (OFFICIAL_VERSION 13); A.5c, the desktop's start-up places:
  read by the collector as start-up files on every system (Hyprland's backups not judged; where
  Omarchy's Lua also loads modules from read too, and Omarchy's hooks folder, John 2026-12-18), with the system's places in the scope record
  so an older baseline doesn't make them new.
- **A.6** Live proof on an Arch Linode, then Omarchy; results in this plan. The Arch golden cases
  come from this run (`detection_proof.py --golden`), moved here from A.3 (John, 2026-12-17): they
  need a real Arch server, and the proofs' setup gains Arch's packages and its web account (`http`).
  The setup's Arch part (`linode/arch`): the read-only and detection proofs install with pacman
  (brought up to date, not the kernel), wire PHP into nginx as `http`, add a repository above
  `core` and a key to pacman's keyring, and expect no SELinux or AppArmor finding. Next: John
  runs `readonly_proof.py --distro arch`, then `detection_proof.py --distro arch --golden`.
  The read-only proof PASSED on Arch (2026-12-18, the sixth run, and again after #425's
  review): the collector wrote nothing. On the way, the setup gained Arch's own mirror and
  retries, and a group of its own for the scanner account, `compromise-checker` (Arch has a
  `scanner` group); the proof learned the changes Arch's login makes on open files
  (sshd-session, systemd-executor, sudo). 37 findings on the fresh server: install steps' modes
  and owners (Postfix, nginx, journald) pacman's list doesn't know, and Linode's image's
  group-writable `/etc` and `/var/cache/pacman`.
- **A.6's declared state** (John, 2026-12-18): the read-only proof's fresh Arch server had 37
  findings, most of them modes and owners a package sets after installing (Postfix's
  `postfix-files`, systemd's `tmpfiles.d`, nginx's temporary folders). `package.changed` no longer
  reports what a file's own package, from a repository, declares so; the declarations are
  checked against pacman's database on the server, the same trust as the modes they explain (CHECKS_VERSION 44,
  SNAPSHOT_VERSION 35). Linode's image `/etc` and `/var/cache/pacman` at 775 stay findings.
- **A.6's detection proof PASSED on Arch** (2026-12-18): every planted attack found, both
  chains, and the golden cases `fresh-arch` and `detection-arch` written. Arch's postfix also
  ships a tmpfiles line for `postdrop` and `postqueue` (`z /usr/bin/postdrop 2755 root postdrop`),
  which is the one in force; its set-group-ID is taken when Postfix's own table says the same.
  The fresh server's remaining findings: the setup's own accounts and login, the planted
  `.user.ini`, and Linode's image's group-writable `/etc` and `/var/cache/pacman`. Next: the
  Omarchy proof.
- **How the Omarchy server is made** (John, 2026-12-18): Omarchy's online install script went in
  June 2026 (`omarchy.org/install` now only points to the ISO), so the proofs' `--distro omarchy`
  does on an Arch Linode what the ISO does in its target: Omarchy's repository first, its key the
  one the checker pins; the `omarchy` package and the ISO's base package list; an owner account;
  then `omarchy-apply-system --install-user owner --first-install` and, as the owner,
  `omarchy-provision-user --first-install`. Two changes for a server: Snapper's config comes from
  Omarchy's template, since the root is ext4 (`snapper create-config` needs btrfs), and ufw lets
  SSH in. Nothing reboots, so what a booted Omarchy runs (Docker's socket, CUPS, Avahi,
  systemd-oomd, power profiles) is started by hand, and Limine's snapshot sync is turned off (no
  ESP, no btrfs). The server's Arch packages come from Omarchy's own copy of Arch
  (`stable-mirror.omarchy.org`, frozen at each Omarchy release) from its first upgrade on, as on
  any Omarchy machine: Omarchy's packages are built against it, and Arch's live mirror had
  already moved past it on the first run (Arch's `hyprgraphics` at `.so` 7, Omarchy's
  `hyprland` needing `.so` 6). Only that mirror, and `-Suu`, so a package newer than Omarchy's
  copy goes back to it; and the lists are fetched again after Omarchy's own `pacman.conf`
  adds `[multilib]`. Linode's kernel stays and nothing reboots,
  though Omarchy's boot-image settings and Limine hook are installed. The packages come signed
  from the repository; the ISO's sha256-only packages (its offline copy) are covered by the
  laptop install, not by this proof. To expect: Omarchy's `/etc/skel` seeds the setup's later
  accounts (the scanner's included) with its start-up files, and Omarchy's pacman hook refuses a
  direct `pacman -Syu`, so a deploy-day run on Omarchy needs `OMARCHY_ALLOW_DIRECT_PACMAN=1`.
- **A.6 on Omarchy PASSED** (2026-12-18). The read-only proof, on its fourth run: the collector
  wrote nothing. On the way: Omarchy's packages need Omarchy's own copy of Arch (#429); the
  collector's `sudo -n -ll -U scanner` labels its connections to systemd's user database, an
  attribute on a socket in memory, traced on an Omarchy laptop (#430, #432). The detection proof:
  every planted attack found, both chains, the repository planted above `[omarchy]` found as
  above the others; golden cases `fresh-omarchy` and `detection-omarchy` written (host
  `omarchy-proof`). The fresh server's findings: Linode's image's group-writable
  `/var/cache/pacman`, the planted `.user.ini`, processes on libraries the setup's upgrade
  replaced, and Omarchy's two pam_exec lines (medium in the proofs, which run no package check;
  information with it, below). Seen in the detection run: Omarchy's `/etc/skel` gives each new
  account about 16 start-up files (autostart entries, Hyprland's Lua), each a medium "new
  startup file" (the proof's `ccadmin`), where a plain copy of `/etc/skel` is meant to be one
  finding (`skel_copy`); the collector's walk of `/etc/skel` left 15 folders unentered. Next: O.1.
- **Omarchy's own pam_exec lines** (John, 2026-12-18): the Omarchy read-only run's fresh server
  had two medium "PAM runs a program" findings from Omarchy's own login files
  (`/etc/pam.d/greetd-greeter` runs `/usr/bin/rm`, `/etc/pam.d/omarchy-login` runs `/bin/sh -c`
  with its script in the file), both `omarchy-settings`'. A pam_exec line in a `pam.d` file that
  is the same as in its signed package (fetched and checked off the server, on every check, the
  first included) is now information (`package_exec`); anywhere else it stays medium, and an
  added or changed one high. The program it runs isn't required to be the same package's (Omarchy's
  run coreutils' and bash's): `package.changed` and `files.unowned` cover it, from the package
  records on the server, until package files are checked against the signed packages (below).
  Only with a known mode and a root owner; never an authselect-built file (CHECKS_VERSION 46,
  OFFICIAL_VERSION 14).
- **Later: package files against the signed packages.** The expected mode, owner and hash of each
  pacman file come from the database on the server, which root can rewrite; checking them, and the
  declarations, against the packages fetched and verified off the server (A.4's download) would
  close that.
- **O.1** The Omarchy install (decision 5) and its docs. Split in three (John, 2026-12-18):
  **O.1a** the installer on Omarchy (pacman, shown first and asked; the note on holding the keys in
  place of the check for other use; no web address, firewall, updates, SSH or sleep changes);
  **O.1b** the entry in Omarchy's menu, and the page's notices about this machine on a personal
  computer; **O.1c** the install proof on an Omarchy Linode, the docs, then John's laptop.
  Added to O.1a (John, 2026-12-18): Omarchy's Python is Arch's, and when an Omarchy release moves
  it to a new version (3.14 to 3.15) the tool's own folder, built on the old one, stops starting.
  Each version now keeps its whole signed release (`release/`, from the installer and the
  updater); a pacman hook runs that kept installer with `--repair` after Python is upgraded,
  which builds the version again for the new Python if it no longer starts, and otherwise leaves
  it be; the old folder stays until the new one is built, and a failure says how to try again.
  Running the installer again on a machine where the tool no longer starts repairs it the same
  way, or with a newer release's installer, which then takes its place (the way out when the
  installed version can't be built for the new Python); an older one's never does, as its code
  would run on the newer version's database. The alternative, a Python of the tool's own, was
  turned down: not from Omarchy's signed packages, and its fixes would only come with the tool's
  releases. For O.1c's docs: the hook is in /etc/pacman.d/hooks, which the checker reads as a
  hooks folder, so a check of this computer would show it; and taking the tool away means
  removing it too (it does nothing once the tool is gone).
  O.1b: the menu entry is /usr/local/share/applications/compromise-checker.desktop, with the
  tool's icon in /usr/local/share/icons; it opens the page in a window of its own as Omarchy's
  web apps do (omarchy-launch-webapp, which needs a Chromium-based browser), or in the default
  browser if that doesn't work. The page's words about "this machine" already fit a personal
  computer (a check missed while it's asleep runs late; the address warning names a PC), so
  they stay. Taking the tool away removes these two files as well (O.1c's docs). To see on
  John's laptop in O.1c: whether the menu shows the entry at once, as
  /usr/local/share/applications is new there (Omarchy's shell may not watch a folder made after
  it started: then omarchy-restart-shell or a new login, and the docs say so); and without a
  Chromium-based browser, Omarchy's own notice says so before the default browser opens.
  O.1c's proof: `install_proof.py --distro omarchy` makes an Arch Linode Omarchy with the
  read-only proof's own Omarchy steps and nothing else of its setup, then proves the refusals
  (a changed file, no terminal, a server's options, a no), the install after two typed yeses
  with pacman's command shown first (pango taken away so there is one), that nothing else
  changed (firewall, SSH settings, sleep, packages), what it set up (account, local address,
  private keys, menu entry, icon, hook, kept release, a PDF), pacman's hook rebuilding the tool
  after Python is installed again, and a reboot.
  PASSED 2026-12-19, 32 of 32 (the install itself 32 s), on the third run: the first found
  Omarchy's ufw marked on with nothing loaded (#438), the second that the Linode lost its network
  at the reboot, Omarchy having turned off systemd-networkd (#439). The install on John's laptop
  waits for the next release: 0.2.0's installer refuses Omarchy.
- **O.2** README, install page and site; packs for Arch as threats call for them (decision 4).
  The format reads `release: arch` from the release after 0.3.9; the pack drafter proposes Arch's
  builds from its archive (its PR #37), and `pack_proof.py` proves them on an Arch server.

- **/etc/skel read as a home is** (John, 2026-12-18). The Omarchy detection run showed each
  new account's copies of Omarchy's `/etc/skel` (autostart entries, Hyprland's Lua, its toggles)
  as a medium "new startup file" each: the collector walked all of `/etc/skel` three folders
  deep, Omarchy's goes deeper (8,471 files on an Omarchy laptop), the walk was cut, the startup
  section incomplete, and `skel_copy` needs it whole. The collector now reads `/etc/skel` for
  the start-up files and folders a home is read for, at a home's depths, and sends those
  files' owners. Checked on the detection golden case with the cut taken away: every copy but
  the toggles file (beyond the old walk) became the one low `skel_copy` finding. The golden
  cases keep the old collection; the next Omarchy detection run's will show it. Accepted (the
  review of #434): against a baseline from the old collector, the skel files beyond its walk
  (Omarchy's toggles, its hooks, Lua below `.config/hypr`) show as new start-up files once,
  and a new home's copies of them as their own; only dev builds made such baselines, as Arch
  and Omarchy came after 0.2.0.

## Sources

- The Omarchy 4.6.1 laptop: `/etc/os-release`, `/etc/pacman.conf`, `/var/lib/pacman/local/`, `pacman -Q`.
- Arch Linux Archive: <https://archive.archlinux.org/packages/>
- Arch's security tracker (not used, decision 4): <https://security.archlinux.org/>
- Omarchy: <https://omarchy.org/>, its package repository <https://pkgs.omarchy.org/stable/x86_64/>
