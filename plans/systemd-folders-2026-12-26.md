# Every folder systemd loads from (2026-12-26)

## The problem

The collector up to 0.3.11 didn't read every folder systemd loads units, programs and settings
from. A service kept in one of them wasn't reported. Found by the review of #544. John decided on
2026-12-26 to fix it privately, with a security advisory (GHSA-gc9w-wmhg-524j), and to publish
both with 0.3.12.

## As built

- **Read now:** `system.attached` in `/etc` and `/run`; users' units in `/etc/xdg`,
  `/usr/share`, `/usr/local/share` and `~/.config/systemd/user.attached`; the environment
  generators; `environment.d`; `system.conf`, `user.conf` and their `.d` folders outside `/etc`;
  what runs at a shutdown and around sleep.
- **The collection says where it looked** (`systemd_scope`), as start-up files do since A.5c.
- **With an older baseline,** a file in one of these folders isn't judged new unless it changed
  after the baseline. That rests on the server's dates, which root can set, so the report names
  every such file that isn't its signed package's own, up to 20.
- **An update that rewrote its package's own file** counts into the low update finding, although
  the baseline's package had the file: nobody had looked, so it doesn't mean that an operator had
  removed it. The owners of the few new files under `/usr/lib` are sent for this.
- **Two links of systemd's own that an update makes again** aren't new files, also where the package
  check has no result (John, 2026-12-31): `/etc/xdg/systemd/user` adds nothing to
  `/etc/systemd/user`, and `/etc/modules-load.d/modules.conf` is as old as `/etc/modules`.
- **In homes too,** a start-up file in a place first looked for now is counted, no longer named,
  when it is its signed package's own.

## Added the same day: links, and settings applied at each start

John decided on 2026-12-26 to close two related gaps under the same advisory.

- **Links out of the unit folders** (`systemctl link` makes one): only the link was recorded, so
  a later edit of the file behind it gave no finding, with any baseline. That file's hash is
  recorded now, and the drop-ins or units in a linked folder, one level deep. Only hashes, under
  the rules for files in homes, and only names systemd reads there. With an older baseline, a
  linked file changed since then is a finding, and one unchanged since is named.
- **`tmpfiles.d`, `modules-load.d`, `modprobe.d` and `binfmt.d`,** in `/etc`, `/run`,
  `/usr/local/lib` and `/usr/lib`. A line there can write a file, load a module, or run a
  command as root at each start.
- **Packages put 20 to 60 files in `/usr/lib/tmpfiles.d`.** With an older baseline, naming each
  would hide a planted one. Those a package owns and has a checksum for, by the server's
  records, are counted, and the others are named or judged. A changed package file is
  `package.changed`'s. A file changed since the baseline is counted only if packages were updated
  since. Root can still forge both of a package's lists, as for any packaged file.
- **`/run/tmpfiles.d/static-nodes.conf`** is made again at each boot from the kernel's modules, so
  a kernel update changes it; `kmod.conf` beside it is the same. Neither is judged while it is
  root's and every line makes a device only root can open, or a folder, under `/dev`.
- **From the agent review:** a linked folder is read last, by itself, and never in place of a
  folder's own walk (one link could have hidden another account's units). A signed package
  vouches for where its link points, never for the file there.
- **From the second review:**
  - A file with a second name (a hard link) isn't hashed, so an edit behind such a link gave no
    finding. Its change time is compared now. The rule against reading such files stays.
  - A link to a folder deeper than the walks go, or to a file there, is read.
  - The files in `/usr` that the system's unit links lead to (dracut's services on the RHEL
    family) are looked up in the package records. Only a file found there counts as a package's.
    One never looked up, such as a home's link's, doesn't.
  - A file in `/usr/lib`'s four that no package owns is medium when it changes too, whatever the
    updates.
- **From the review of those fixes:**
  - The same goes for any file that isn't hashed: one padded past 8 MB, or named like a shell
    history.
  - The same gap was open for every cron, start-up and package-hook file in a folder, in homes and
    in `/etc`. John decided on 2026-12-26 to close it for homes' start-up files here too; the one
    rule covers them all.
  - A link in the system's cron, start-up or hook folders (`/etc/cron.daily/backup` to
    `/opt/backup.sh`) was recorded alone too. John decided on 2026-12-26 to follow those as well:
    the file's hash and change time, never its text. A target in a folder the module reads anyway
    isn't hashed again, so an edit in `/etc/init.d` isn't reported once for each `rcN.d` link.
    Fresh Ubuntu 24.04, Rocky 9, AlmaLinux 10 and Arch-based systems have two such links at most.
  - Where a link leads in the end is always recorded. One that says the same and leads elsewhere
    is a medium finding, whatever the updates: a link on the way there was moved. The first look
    is only for a baseline whose collector didn't follow links.
  - A linked file the package records don't know is medium when it changes, whatever the updates.
  - The system's linked files are read before any home's, so an account's large files can't use
    up the time for them.
  - A link that isn't followed (onto a network mount, or a loop) and files past a limit are said
    in the collection.
- **From the third agent review:** crontabs in the spool that are links are followed (cronie runs
  them); a link to a file deeper than its folder's walk goes is hashed; a home's link to a folder
  outside it can't put off the system's files; a boot file a link leads to as well stays named;
  and where the package records couldn't be read, no linked file is called unowned.
- **From the third OpenCode review:** the files the collector looks for by name (`/etc/crontab`,
  `/etc/rc.local`, `/etc/profile`, `/etc/ld.so.preload`) had the same gap: with a second name one
  gave no finding at all, and behind a link an edit gave none. So did a linked `/etc/fish/conf.d`.
  John decided on 2026-12-26 to close both, with the policy's sentence widened. A named file is still sent as text where it was;
  only one that isn't gets a walked file's facts. One a baseline from before 0.3.12 said it
  couldn't read isn't new unless it changed since. `/etc/ld.so.preload` stays high behind a link.
- **From the fourth agent review:**
  - `functions` and `completions` in `/etc/fish` and `/etc/lightdm/lightdm.conf.d` are read through
    a link as well, so they are treated as `/etc/fish/conf.d` is.
  - Whether a link's target is a first look is decided by the baseline's collector alone, in every
    section. Renaming a folder leaves its files' change times, so an older file could be moved
    behind a link unseen.
  - A file "the baseline couldn't read" must be one the collector looks for by name.
  - A link moved as a packaged unit became an alias stays medium during updates: nothing here shows
    that an update did it.
  - `/etc/ld.so.preload` is high wherever its link leads, and so is the file it leads to.
- **From the fourth OpenCode review:** dnf runs the lines of the files in its `pre-` and
  `post-transaction-actions.d`, dnf5 those in `actions.d`, and Omarchy the files in a home's
  `hooks/NAME.d`, also where that folder is a link. They are read as the others are. A named link
  whose file is hashed no longer leaves its section "not fully collected". Against a 0.3.11
  baseline, a named file with a NUL byte still counts as new: that collector left no word of it.
- **What else is made in `/run/tmpfiles.d` at a boot:** nothing. Rocky 9, AlmaLinux 10 and Ubuntu
  22.04, 24.04 and 26.04 (their cloud images, started once each on 2026-12-26) and Arch have only
  kmod's lists there, so the rule for those two names is enough.

- **The start-up disk (2026-12-27, John's yes):** on the makers' cloud images `/boot/efi` is a FAT
  disk of its own. The walk of `/boot` stops there, which left `privileged_files` and
  `unowned_executables` incomplete on every such server, so a new privileged file was "uncertain"
  and counted half (a lone one 8.4% in place of 29%, measured on
  Ubuntu 24.04 and Rocky 9 against a 0.3.11 baseline). The search
  goes into `/boot/efi` now, when a local disk's file system
  is mounted there (any other could hang, and is a gap), and a mount inside it is still a gap,
  also of a network type (counted as `unseen`, with folders that couldn't be listed).
  A first version stayed out where the mount table said FAT; the agent review showed how someone
  with root could then hide a file that way. Collectors before 0.3.12 only counted the folder,
  so where the later one found the disk, that one folder doesn't make a baseline of theirs
  doubtful. Files under `/boot` are never called unowned.

## Left out

- `credstore` folders: they hold secrets, and nothing in them runs.
- `sleep.conf`: it runs nothing.
- A linked folder inside the system's start-up folders, other than those above: the link
  and where it leads are recorded, and nothing in it is read, as nothing runs what is there.
