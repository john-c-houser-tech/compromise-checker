# Collector modules

What each collector module reads, why, and what it sends back. The security
and privacy policy (§7) promises this list; keep it in step with
`checker/collector/collector.py`.

Every file is opened read-only, without following a final symbolic link,
without blocking on pipes or devices, and without updating its access time
where the kernel allows. Anything that is not a regular file is described
(type, owner, link target) instead of read. Text is masked for secrets before
it leaves the server (masking rules version 8, listed in the policy §7).
Masking works on whole lines, so a secret can never be split across two
reads. Password hashes in the standard crypt formats (`$1$`, `$2b$`, `$5$`,
`$6$`, `$7$`, `$y$`, `$gy$`…) are masked wherever they appear, salt
included, for example in a copied shadow line pasted into a config file or
`usermod -p<hash>` in a sudo log. This rule runs last, so a `password=`
value is still masked whole; each format's fields are bounded, so it runs
in linear time even on hostile input.
The old 13-character DES format can't be told apart from ordinary text and
is not masked. A name given at a login prompt that isn't an account can be a
password typed in the wrong box, so in failed-login messages — sshd's
`Invalid user X` and `… for invalid user X` (or `illegal user`), login's
`FAILED LOGIN … FOR 'X'` (util-linux's `FROM host` and shadow's
`on 'tty' from 'host'` forms), su's `user X does not exist`, pam_sss's
`received for user X: … (User not known …)`, and PAM modules' companion
`authentication failure; … user=X` — the name is masked as
`unknown_user` unless it is an `/etc/passwd` account name. Command-line
options that take a password without saying so are masked too: `sshpass
-p`, `redis-cli -a`, `docker`/`podman`/`helm login -p`, `curl`/`wget -u
user:password`, openssl's `pass:`, `htpasswd -b`'s password, and values
after `aws_secret_access_key`-style key names. The name is taken
whole, up to the fixed text its message puts after it (` from <address>
port`, `', `, ` does not exist`, `: <code> (User not known`), never as a
single word, since a typed password can hold spaces, colons and quotes; it
is bounded at 256 characters, so matching stays linear. The name is
compared with the accounts exactly as submitted — only login's one framing
pair of quotes (`FOR 'name'`) is removed, and a quoted name runs to its last
closing quote — so `root'` or `'root'` given to sshd is never taken for
`root`. This rule runs first, so it judges the name as written. Two fixed vocabularies are never masked, because they look like
`key=value` settings but can't hold a secret and are exactly what the checks
compare: sudo's `NOPASSWD:` and `PASSWD:` tags in a line that is a sudo rule
(`user host = (runas) TAG: command`), and only where a command spec starts —
after the rule's `=` or an unescaped `,`, before the command — never in a
command's arguments or a comment; anywhere else, such as a log line,
`PASSWD: x` is masked like any password label),
and PAM control flags and `pam_debug` arguments where both the key and the
value are PAM's own words (`auth_err=die`, `new_authtok_reqd=ok`,
`auth=authinfo_unavail`). A private key block runs only as long as its lines look like key
material — a base64 token alone on the line (`=` only as end padding), a
PEM header or a blank line, or, for a key logged line by line, one base64
token straight after the same program tag as its `BEGIN` line (the log
prefix is kept and masked like any text) — and for at most 256 lines. The
first other line ends it and is masked normally, so a fake `BEGIN … PRIVATE
KEY` line can't hide the log lines after it; such a block is counted as
`private_key_unterminated`. An unfinished last line cut off by a time limit
is never sent, since masking might not recognise a secret's missing end. Two cases fail closed — nothing is sent rather than risk an unmasked
secret: a line longer than 1 MiB is replaced by a marker giving its length,
and a compressed file in a format the server's Python cannot open (for
example `.zst`) is described as unreadable instead of being sent raw.

## `host_facts`

**Why:** identifies the host across runs, records the clock for timeline
correction, and captures security settings whose change is itself a finding.

| Record | Read from | Contents |
|---|---|---|
| `os_release` | `/etc/os-release` (or `/usr/lib/os-release`) | All fields |
| `uname` | kernel | System, node name, kernel release and build, machine |
| `machine_id` | `/etc/machine-id` | Stable host identifier (survives IP and name changes) |
| `uptime` | `/proc/uptime`, `/proc/stat`, boot id | Seconds up, boot time, boot id |
| `clock` | system clock, `/etc/localtime` link | UTC time, time-zone names |
| `kernel_taint` | `/proc/sys/kernel/tainted` | Taint flags (DESIGN.md §8.1) |
| `mandatory_access_control` | `/sys/fs/selinux/enforce`, `/sys/module/apparmor/parameters/enabled` | SELinux mode; AppArmor on or off |
| `hardware` | `/proc/meminfo`, CPU count | CPUs, memory |

## `auth_log`

**Why:** the authentication log records logins, failed logins, sudo use,
`su`, account changes and SSH configuration problems — the raw material for
DESIGN.md §8.3.

**Reads:** in `/var/log`, `secure` and its date-suffixed rotations (RHEL
family) or `auth.log` and its numbered rotations (Ubuntu), decompressing
`.gz`, `.xz` and `.bz2`. Files last written before the look-back window are
skipped, since nothing in them is new. Each file is sent whole, up to the
per-source size limit.

**Sends:** one source per file (name, size, times, mode, owner, inode,
compression), its masked content in chunks, and a `summary` record (files
found, sent, and skipped as older than the window). Unreadable entries — for
example the log replaced by a link to `/dev/null`, however old — become
`unreadable_file` records, which are themselves evidence. The look-back
window only ever skips regular files. If `/var/log` itself cannot be listed,
the module ends with status `error`.

Systems that log authentication only to the systemd journal (no `secure`
or `auth.log`) send an empty summary here; `auth_journal` covers them.

## `auth_journal`

**Why:** the same authentication messages as `auth_log`, from the systemd
journal. On hosts without a syslog daemon the journal is the only copy, and
where both exist, comparing the two shows a log edited in one place only
(DESIGN.md §8.2).

**Runs:** `journalctl --output=json --no-pager --quiet --all
--since=@<window start> --output-fields=<list> SYSLOG_FACILITY=4
SYSLOG_FACILITY=10` — only the auth and authpriv facilities, which are what
`secure` and `auth.log` hold. `--all` stops journalctl from silently
replacing fields over 4 KiB with `null`; the collector's own line limit
applies instead, and is recorded.

**Sends:** one `command` source of journal entries, one JSON object per
line, with only these fields: `MESSAGE`, `PRIORITY`, `SYSLOG_FACILITY`,
`SYSLOG_IDENTIFIER`, `SYSLOG_PID`, `_SOURCE_REALTIME_TIMESTAMP`,
`_HOSTNAME`, `_TRANSPORT`, `_PID`, `_UID`, `_GID`, `_COMM`, `_EXE`,
`_SYSTEMD_UNIT`, `_AUDIT_SESSION`, `_AUDIT_LOGINUID`, `_BOOT_ID`, plus the cursor,
times, sequence numbers and boot id journalctl always adds. The process
command line (`_CMDLINE`) is never requested. Each entry is decoded and
every field value masked on its own — never the JSON text, where escaped
quotes would hide a quoted secret's end from the rules. Masking state is
kept per field across the whole source, so a private key logged over several
entries is masked to its end. journalctl writes a
field that is not valid UTF-8 as an array of byte values, and those bytes
are masked too. A line that can't be parsed is not sent (fail closed) and is
counted as `unparsed_line`.

## `accounts`

**Why:** new accounts, extra UID 0 accounts, service accounts gaining a
login shell or a password, new members of powerful groups, and history files
switched off (DESIGN.md §8.3).

| Record | Read from | Contents |
|---|---|---|
| `account_file` | `/etc/passwd`, `/etc/group`, `/etc/shadow` | Type, owner, mode, size, inode, times |
| `account` | `/etc/passwd` | Name, UID, GID, home, shell, line number, and the password field's *status* (`shadowed`, or as below). The comment (GECOS) field, usually a full name, is not sent. |
| `group` | `/etc/group` | Name, GID, members, line number |
| `password_status` | `/etc/shadow` | Per account: `empty`, `no_password` (`*`, `!!`…), `locked` or `set`; the hash *algorithm* (yescrypt, sha512, md5, des…); last change, minimum, maximum, warning, inactivity and expiry, in days and as dates |
| `shell_history` | each home directory | Type, owner, mode, size, times and link target of known history files (`.bash_history`, `.zsh_history`, fish, MySQL, PostgreSQL, Python, SQLite…) |
| `malformed_lines` | any of the three | Line numbers only |
| `incomplete_file` | any of the three | Read only to its last whole line within 8 MiB: later entries are missing |

If `/etc/group` or `/etc/shadow` can't be read, an `unreadable_file` record
says so. **Never sent:** password hashes — `/etc/shadow` is reduced to status on the
server (Phase 1 plan, decision 1), and so is a hash found in `/etc/passwd` —
and the contents of history files (policy §7). A malformed line is reported
by number only, since it could hold anything.

### Home directories, including domain users

Accounts that log in through NSS — SSSD, LDAP, Active Directory, winbind —
are not in `/etc/passwd`, but their keys and shell history count just the
same. So homes are also found on disk: a directory one or two levels below
a home root (`/home`, the parent directories of regular users' homes, and
the fixed part of SSSD's `override_homedir`, `fallback_homedir` and
`homedir_substring` settings) that holds `.ssh` or a history file and
belongs to no `/etc/passwd` account is an *unlisted home*. A home that is a
symbolic link (`/home/alice` → `/srv/alice`) is followed to its target, as
sshd follows it, but never descended through. A home root that is itself a
link (`/home` → `/srv/homes`) is searched at its target. If a root can't be
searched, or the search is cut short, the `homes` record says so
(`complete: false`): some keys may not have been looked at. (Protection
doesn't depend on the search; see "Protected files".) A
home-like directory is still searched one level below (`/home/CORP/.ssh` and
`/home/CORP/alice`). Only those three
SSSD settings are read from `sssd.conf`; nothing from it is sent. NSS itself
is not asked: with SSSD's defaults it lists no domain users, and a lookup
can reach the directory server and write SSSD's cache on the target.

A `homes` record — from `accounts` and from `ssh` — gives the roots
searched, how many directory entries were examined, whether the search was
cut short (at 20,000 entries or the module's time limit, checked while each
directory is read), the unlisted homes, and the homes not examined because
of their mounts (see "Network drives and automounted folders"). Their history files are
described (with `home_source: directory` and the owner's UID), protected
like any other, and their keys listed by the `ssh` module.

## `sudoers`

**Why:** new sudo rights, especially `NOPASSWD` (DESIGN.md §8.3).

**Sends:** `/etc/sudoers` and every file it includes (`@include`,
`#include`, `@includedir`, `#includedir`; quotes, backslash escapes,
relative paths and `%h` resolved as sudo does; up to 8 levels), masked. Each included directory also
gets an `include_dir` record listing its files and whether sudo reads each
one (sudo skips names ending in `~` or containing a `.`); every file is sent
either way, since a skipped one is still evidence.

Also a `sudo_input_logging` record: whether sudo writes its input to disk,
judged from that text, `/etc/sudo.conf`'s plugins and `nsswitch.conf`'s
`sudoers:` line (read, not sent). Where that line names a directory as
well (`sss`, `ldap`), sudo itself is asked what it applies to the account
that ran the collector (`SUDO_USER`): `sudo -n -ll -U <account>`, whose
listing shows directory rules too; `log_input`, `log_stdin` or `LOG_INPUT`
in its defaults or a rule's options is `on`. `off` needs proof the
directory answered, since sudo quietly lists only the files' rules when it
can't reach it: SSSD's sudo responder running (its socket, and the process
in its pid file), for `sss`; a listed `LDAP Role:`, for `ldap`; and no
warning from sudo. A failed, cut-short (over 256 KiB) or unrecognised
listing leaves it `unknown` (`directory_lookup` says which;
`lookup_command` records the command and its executable's SHA-256). Where
the sudoers files set `mail_always`, `mail_all_cmnds` or `log_servers`,
the look-up isn't made (it would mail the administrators or reach a log
server) and the state stays `unknown`. The answer holds as of the look-up:
directory rules can change before the next collection. sudo logged
nothing about root's listing on any of the seven proof images; should a
sudo log it (`COMMAND=list`), the analysis marks that one line as the
tool's own, only for a bundle whose look-up ran and only after the
collector's own sudo. Ubuntu 26.04's `sudo-rs` has no input logging at
all (it ignores `log_input` and `LOG_INPUT`) and lists rules without the
defaults' header; its listings are read the same way. Account names may be fully
qualified (`scanner@corp.example.com`, `CORP\scanner`). The controller sends the mail key only where it is `off`
(see `mail`).

## `ssh`

**Why:** `sshd_config` changes (root login, ports, key file locations,
`AuthorizedKeysCommand`) and new or changed authorized keys for any account,
root and service accounts included (DESIGN.md §8.3).

**Sends:** `/etc/ssh/sshd_config` and every file its `Include` lines name
(globs resolved relative to `/etc/ssh`, up to 8 levels), masked. The
configuration is read as sshd reads it — includes expanded in place, the
first global `AuthorizedKeysFile` winning, `none` meaning no key files —
to find the key file locations: that global value (or sshd's defaults
`.ssh/authorized_keys` and `.ssh/authorized_keys2` if it isn't set), plus
every location set inside a `Match` block, since those apply to some logins.
`authorized_keys_locations` records which is which. Each location is
expanded for every account (`%h`, `%u`, `%U`, `~`). For each key file found:

- `authorized_key`, one per key: account, file, line, key type, the
  SHA-256 fingerprint exactly as `ssh-keygen -l` and sshd's logs show it
  (for a certificate, the fingerprint of the key inside it, as OpenSSH
  gives it, with `certificate: true`), the key's size in bytes, its options
  as a list of names and values — each value decoded as sshd decodes it and
  then masked; for `environment`, the variable's name (masked), and its value only
  for the loader and interpreter variables a check needs (`LD_PRELOAD`,
  `LD_LIBRARY_PATH`, `LD_AUDIT`, `PATH`, `PYTHONPATH`, `PYTHONSTARTUP`,
  `PERL5LIB`, `PERL5OPT`, `RUBYOPT`, `RUBYLIB`, `NODE_OPTIONS`, `BASH_ENV`,
  `ENV`, `PROMPT_COMMAND`) and a few harmless ones (`HOME`, `SHELL`, `LANG`,
  `LC_ALL`, `TZ`) — any other value could be a secret no pattern recognises,
  so only its length is sent; an option sshd doesn't know, which makes it
  ignore the line, is replaced by its length and `known: false` — and its comment (masked). If the type
  on the line and the type inside the key differ, both are given.
- `authorized_keys_file`: the file's owner, mode, size, times and inode, the
  number of keys, and the line numbers of lines that are not keys. Only the
  first 1 MiB is read, whole lines only (`truncated` says if more was left).
- `ssh_dir`: facts about each home's `.ssh` directory.

Unlisted homes (see `accounts`) are checked too, at every location that
doesn't need the account name; their keys carry `account: null`,
`home_source: directory`, the home and its owner's UID. For an absolute
per-user location such as `/etc/ssh/keys/%u`, every file there is read, and
one that matches no local account is marked `unattributed`.

**Not collected:** keys that sshd gets from an `AuthorizedKeysCommand` (for
example SSSD's `sss_ssh_authorizedkeys`, from LDAP or Active Directory)
exist only in the directory service; running the command would query it.
The command itself is in the collected configuration.

**Never sent:** the keys themselves, and any line that isn't a public key,
including one whose key data holds no recognised key type (only its number —
someone may have pasted a private key).

**Links are followed, as sshd follows them.** A key file reached through a
symbolic link — the file itself, or a linked `.ssh` directory — still grants
access, so its keys are listed: each `authorized_key` and
`authorized_keys_file` record gives the configured path and the `resolved`
one, and an `authorized_keys_link` record lists every link on the way. This
is safe because nothing but public keys' fingerprints, options and comments
is ever taken from the file: a link to `/etc/shadow` yields only "line 1 is
not a key". The resolved file must still be a regular file.

## `pam`

**Why:** `pam_exec` and other added lines, and unknown or replaced modules
in the PAM module directory (DESIGN.md §8.3).

**Sends:** `/etc/pam.conf` if present and every file in `/etc/pam.d` (up to
1024; a `config_dir` record gives the count and says if any were left out),
masked; authselect's `/etc/authselect/authselect.conf` (its profile and
features) and `/etc/authselect/user-nsswitch.conf` (the operator's maps, which
authselect merges into `nsswitch.conf`), each if present, the `config_dir`
record saying whether it was (`authselect_conf`, `user_nsswitch`); every file in
`/usr/lib/pam.d` and `/usr/etc/pam.d`, where Linux-PAM reads a service or stack
`/etc/pam.d` lacks, the same way, with a `vendor_dir` record for each saying it was
looked in (`present`: there, not there, or not read; `entries`, `truncated`);
the mode and owner of each folder those files are in (`pam_folder`), and which of them has
an access list (`access_lists`); and a directory walk (see "Directory walks") of each PAM module
directory found (`/usr/lib64/security`, `/usr/lib/<architecture>/security`
and their `/lib` equivalents, each walked once at its real location), with
the SHA-256 of every file up to 8 MiB.

## Persistence: `cron`, `systemd`, `startup`, `hooks`

**Why:** the places an intruder leaves something to run again — on a
schedule, at boot, at login, or when packages or devices change
(DESIGN.md §8.4).

All four work the same way. Single files are sent as text through links
(see "Configuration files that are links"). Directories get a walk (see
"Directory walks") with the SHA-256 of every file up to 8 MiB, recorded as
`file` records with a `walk_summary`, and then the text of each file in them
up to 256 KiB. A file with a NUL byte in its first 8 KiB (a compiled
generator, for example) or a longer file gets a `content_skipped` record
instead; its hash is still in the walk. A directory reached through a link
is recorded as a `config_link` and walked once at its real location
(`/lib/systemd/system` is usually `/usr/lib/systemd/system`); every further
link to it still gets its own `config_link` (with `already_walked`, and the
home and accounts for a home's directory), so one user's unit directory
linked to another's still shows. Likewise every link to a single file
already sent (`/etc/profile` → `/etc/rc.d/rc.local`) gets a `config_link`
marked `already_sent`. A link in one of the system's cron, start-up or hook
folders says where it leads in the end (`resolved`), and, for a file outside
the folders the module reads, that file's hash and change time (`target_sha256`,
`target_ctime`), never its text. A pacman hook behind a link in a system
location is sent as text too. A single file that isn't sent, as it is a link
to a place not read or has a second name, gets a `file` record as a folder's
file does: its owner, size, dates and hash, or the reason it wasn't hashed.
So does a pacman hook. Where one of these folders is a link, the files read
there get one each, with `reached_from`, and no text: `conf.d`, `functions` and
`completions` in `/etc/fish` (`*.fish`); `/etc/lightdm/lightdm.conf.d`
(`*.conf`); dnf's `pre-transaction-actions.d` and `post-transaction-actions.d`
in `/etc/dnf/plugins` (`*.action`); `/etc/dnf/libdnf5-plugins/actions.d`
(`*.actions`); and each `NAME.d` of Omarchy's hooks in a home. All text is
masked, and the protection rules below decide what may be read at all.

| Module | Sends as text | Walked without text |
|---|---|---|
| `cron` | `/etc/crontab`, `/etc/anacrontab`, `cron.allow`/`deny`, `at.allow`/`deny`; `/etc/cron.d` and `/etc/cron.{hourly,daily,weekly,monthly,yearly}`; every user's crontab (`/var/spool/cron/<user>` on RHEL, `/var/spool/cron/crontabs/<user>` on Ubuntu); queued `at` jobs (`/var/spool/at`, `/var/spool/cron/atjobs`), without their environment (below) | Running `at` jobs' output (`/var/spool/at/spool`, `/var/spool/cron/atspool`): anything a job printed |
| `systemd` | `system.conf`, `user.conf` and their `.d` directories, in `/etc/systemd` and its `/run`, `/usr/local/lib` and `/usr/lib` counterparts; system and user unit directories in `/etc`, `/run` (including `transient` and the generators' output) and `/usr/local/lib`, `/usr/lib`, `/lib`; user unit directories in `/etc/xdg`, `/usr/local/share` and `/usr/share`; the `system.control` and `system.attached` directories in `/etc` and `/run`; generator and environment generator directories in `/etc`, `/run`, `/usr/local/lib`, `/usr/lib`, and `/lib`'s generators; what runs at a shutdown or around sleep (`/usr/lib/systemd/system-shutdown`, `system-sleep`); `environment.d`, `tmpfiles.d`, `modules-load.d`, `modprobe.d` and `binfmt.d` in `/etc`, `/run`, `/usr/local/lib` and `/usr/lib` (scripts as text, programs by hash); for each link, where it leads in the end (`resolved`), and, out of all these, the hash and change time of the file there, or the drop-ins or units in the folder it leads to, by hash, as for a file inside them that is deeper than the walks go (`reached_from`; at most 50 folders and 500 files for the system, and for each home); which places these are (`systemd_scope`) | `/var/lib/systemd/linger` (users whose own units start at boot); `~/.config/systemd/user`, `~/.config/systemd/user.attached`, `~/.config/systemd/user.control` and `~/.local/share/systemd/user` in every home |
| `startup` | `rc.local`, `/etc/init.d`, `/etc/rc.d`; `/etc/environment`, `/etc/security/pam_env.conf`; the system shell start-up files (`/etc/profile`, `profile.d`, `bashrc`/`bash.bashrc`, zsh, fish, csh); `/etc/skel` read as a home is, for the same start-up files and folders at the same depths (what `useradd -m` copies into a new home; Omarchy's thousands of other files there are left out, so the walk is whole); `/etc/update-motd.d`; `/etc/xdg/autostart`; `/etc/ld.so.preload`, `/etc/ld.so.conf` and `ld.so.conf.d`; a desktop's sessions and display managers' settings (`/usr/share/wayland-sessions`, `/usr/share/xsessions`, `/etc/greetd`, `/etc/sddm.conf` and `sddm.conf.d`, `/etc/lightdm`, gdm's `custom.conf`) | `.config/fish/conf.d`, `.config/autostart` and `.bashrc.d` in every home, and a desktop's start-up places: Hyprland's configuration (`.config/hypr`) and where Omarchy's Lua also loads modules (`.local/state/hypr`, `.local/state/default`, `.config/default`, `.local/state/omarchy/toggles/hypr`, `.local/state/omarchy/workspace-layouts`, the theme's `hyprland.lua`), Omarchy's hooks (`.config/omarchy/hooks`), the session's environment (`.config/environment.d`, `.config/uwsm`, systemd's `user.conf` and `user.conf.d`) and the user's own sessions (`.local/share/wayland-sessions`, `.local/share/xsessions`) — in these folders a link's target is hashed too, under the same checks as a named file's (`resolved`, `target_sha256`), and each entry says which folder it was found under (`startup_dir`), wherever a link to the folder leads; `bin` and `.local/bin` in every home (not a home of `/`, nor one leading into the system's command folders), each file listed as a `home_startup_file` with `home_bin`, hashed, never read; a `system_commands` record of the names in `/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`, `/usr/local/bin`, `/usr/local/sbin` and `/snap/bin` (and whether they were all read); plus a `home_startup_scope` record of what a home is looked at for, and of the system's start-up files and folders read (`system`), so a file in a place an older collector didn't read isn't judged new; plus a `home_startup_file` record with the SHA-256 of each of `.profile`, `.bash_profile`, `.bash_login`, `.bashrc`, `.bash_logout`, zsh's, csh's and fish's start-up files, `.pam_environment`, `.xprofile`, `.xsession`, `.ssh/rc`, `.ssh/environment` and `.bash_aliases` (which Debian's and Ubuntu's `.bashrc` reads) — for one that is a link, the SHA-256 of the file it leads to (`resolved`, `target_sha256`), under the same checks |
| `hooks` | `/etc/apt/apt.conf` and `apt.conf.d` (`DPkg::Pre-Invoke` and the like); `/etc/dpkg/dpkg.cfg` and `dpkg.cfg.d`; `/etc/dnf/dnf.conf`, `/etc/yum.conf`, `/etc/dnf/plugins` (including `post-transaction-actions.d`), `/etc/yum/pluginconf.d`, libdnf5's plugin directories, and the Python dnf plugins; `/etc/pacman.conf` and pacman's hooks: the `*.hook` files directly in `/etc/pacman.d/hooks`, `/usr/share/libalpm/hooks` and every `HookDir` pacman.conf or a file it includes names (each path on the line, as pacman splits it; absolute, without `..`; a folder outside the system locations is listed and hashed, its text not sent); udev rules in `/etc`, `/run`, `/usr/local/lib`, `/usr/lib` and `/lib` | — |

Homes are found as in `accounts` (including domain users' homes), and each
of `systemd` and `startup` records the search's `homes` summary. Nothing in
a home is sent as text: files there are listed and hashed only, so a changed
`.bashrc` or a new user unit shows against the baseline without anything a
user wrote leaving the server.

**Limit: the first check.** A hash shows change, not content. On a server's
first check there is no baseline, so a backdoor already in a home start-up
file or a user unit before that check is not recognised from its text. What
the first check still has: a home start-up file whose hash differs from the
`/etc/skel` file of the same name is reported as customised (one that
matches is known to be unchanged), and any user unit or user autostart entry
is reported by name, owner and times, since servers rarely have one. Their
contents are left for a person on the server to read, unless the opt-in
below collects them.

**Units of signed-in accounts, and named folders** (from 0.3.14 on). Each signed-in account's
systemd also loads units from memory, in `/run/user/<UID>/systemd`. `systemd` lists and hashes the
files in those folders of it that systemd reads (`runtime_uid` and `accounts` say whose). Their text
is never sent. On a desktop, and on some servers, systemd makes units there itself. The collector
reads each and says so in `made_from`, only where it is sure:

- `nothing`: it has only settings that start nothing, such as what to start before it;
- `autostart`: systemd made it from an autostart entry that the modules read, and it runs that
  entry's command;
- `dbus`: systemd made it for a D-Bus service, and it runs the command of that service's file in
  `/usr/share/dbus-1`. `system_files` names those that no package owns (`dbus_services`), and a unit
  made from one of them is judged as any other.

A link there is passed over only if the file it leads to is in one of the same folders, and so judged
itself. `made_from_file` names the file a unit was made from.

Variables can make systemd load units from any other folder: `SYSTEMD_UNIT_PATH` and the ones for
its generators, and for an account's own systemd also `XDG_CONFIG_HOME` and the like. The module
looks for them in `ManagerEnvironment=` in `system.conf`, `user.conf` and their `.d` folders, in each
home's `user.conf`, and in the environment of each running systemd. It asks systemd itself which
folders it uses (`systemctl show --property=UnitPath`), as it can have been told at start-up. No other
variable is kept or sent. A settings file whose words can't be read surely is named (`unclear`), and
the coverage says so. Each folder that isn't one of systemd's own gives a `unit_folder` record
(its path, the variable, and whose systemd) for each systemd told so and each variable, and its files are listed and hashed, at most 20 folders.
A `unit_folders_summary` says how many there were and whether all were looked at, and records the
command (`command`: what was run, the program's SHA-256, and why it gave no answer, if so).

**Limit: what is no longer written down.** Only the server's own systemd is asked, and it tells its
unit folders, not its generators'. If someone names a folder in a settings file, has systemd read it,
and deletes the file, nothing shows a generator folder, or any folder of an account's systemd. What a
generator makes is judged, as it's in systemd's own folders.

**Opt-in: home text** (`checker init --home-text`, policy §7). With
`privileged` or `all`, `startup` also sends the masked text of each home
start-up file listed above, and `systemd` and `startup` the text of the
files in the home unit and autostart directories, for the homes it covers;
each module records which in a `home_text` record. The default, `off`, sends
none.

- **`privileged`** covers the homes of: UID 0; service accounts (UIDs
  outside `/etc/login.defs`' `UID_MIN`–`UID_MAX`, 1000–60000 by default);
  members of the `sudo`, `wheel` and `admin` groups (by membership or
  primary group); and every user and local group that sudoers grants rights
  to, read the way sudo reads it (includes followed, `User_Alias` expanded,
  numeric `#uid` and `%#gid` entries and quoted names (`"bob"`) included;
  negated entries ignored; a
  rule for `ALL` covers everyone). A local account must be named exactly. A
  home with no local account (a domain user's) is covered when sudoers names
  a user — or a local admin group lists a member (`sudo:x:27:alice@corp`) —
  whose name, without `@domain` or `DOMAIN\`, is the home's directory name;
  that short form never covers a local account of the same name. A
  domain group's members (`%domain\ admins`) can't be seen without asking
  the directory server, which the collector never does, so their homes are
  covered only by `all`.
- **`all`** covers every home found.

Only files already hashed are read, under the same protection rules, plus
three of their own, judged on the path with every link resolved, parent
directories included (an `~/.ssh` linked to another user's): the file must
lie inside that home (a link leading out of it, to `/opt/shared/profile`
say, is described as unreadable, not sent); never inside another home the
setting doesn't cover, even one inside it or at the same path through a
covered account's link (`/srv/svc` → `/home/amy`) — the most specific home
decides, and a tie closes
(service accounts' homes can be broad: `/srv` holding `/srv/erin`, `/var`,
`/var/www`); and nothing hard-linked is read, even under `/usr` (a service
account's home can be `/usr/sbin`). `/` as a home (several service accounts
have it on systemd hosts) is never covered and never closes anything.
`.ssh/environment` and `.pam_environment` — every home's resolved before
any text is read (`~/.ssh` may itself link to `~/.config/env/ssh`), and
recognised by the path reached, so a `.bashrc` linked to one, or a unit
directory linked to `~/.ssh`, gets the same treatment — are sent with each
value replaced by
`[collector: value withheld]`, except the variables whose value is the
evidence (`LD_PRELOAD`, `PATH`, `BASH_ENV` and the others listed for
`authorized_keys` `environment=` options); a line that doesn't start with a
variable name is withheld whole.

**`at` jobs.** `at` stores a copy of the submitting user's whole environment
in each job, as `NAME=value; export NAME` lines between the `umask` line and
`cd <directory> || {`. Those lines are replaced, before masking, by one
comment giving their count and the variables' names; the header comments,
`umask`, working directory and commands are sent. `at` escapes the spaces in
a value, so no value can put a `cd … || {` line of its own into the file and
end the environment early. A file not laid out this way keeps only its
leading comment lines, and a note says the rest was withheld. A spool
directory reached through a link (`/var/spool/cron` → `/var/spool/at`) is
listed and hashed without text, since its files can't be told apart by
where they lie; its target still gets its own walk.

## `system_journal`

**Why:** kernel and system health (DESIGN.md §8.1): out-of-memory kills,
segfaults, oopses, hung tasks, machine checks, module loads and taint; and
reboots (§8.2): unit starts and stops, shutdown and reboot requests, and
core-dump reports.

**Runs:** `journalctl` with the same options and fields as `auth_journal`,
for `_TRANSPORT=kernel` + `_PID=1` (systemd itself) +
`SYSLOG_IDENTIFIER=systemd-logind`, `systemd-coredump` or `systemd-shutdown`.

**Sends:** one `command` source, masked exactly as `auth_journal`'s.

## `boots`

**Why:** which boots the journal holds, with their first and last entries:
the frame for classifying reboots (§8.2) and for spotting gaps (§8.10).

**Runs:** `journalctl --list-boots --no-pager`. **Sends:** its text as a
`command` source, masked. (JSON output needs systemd 251, newer than Ubuntu
22.04's, so the controller parses the text.)

## `login_records`

**Why:** logins, logouts, boots and shutdowns (`wtmp`) and failed logins
(`btmp`): reboot classification (§8.2), login history (§8.3), and cleared or
edited records (§8.10).

**Reads:** every `/var/log/wtmp*` and `/var/log/btmp*` file (rotations
included, decompressed where the server's Python can), under the protection
rules (a hard-linked one is refused). These files are binary, so masking
can't run on them as they are: the collector parses each record on the
server and sends only fields. Records are 384 bytes on x86_64, ppc64le and
s390x and 400 bytes on AArch64 (64-bit session and time fields); on any
other architecture the files are listed (`login_files`, `supported: false`)
but not parsed, rather than guessed at. **Sends:** a `login_record` for each record
in the window — type, PID, terminal, id, user, host, exit status, session,
time and address — with the four text fields masked like any log text; then
a `login_file` summary per file: file metadata, counts of records, records
before the window, blank (zeroed) records, as log cleaners leave them,
records with an impossible time (before 1970, after 9999, or a damaged
microsecond field: `bad_time`, never sent and kept out of the first and last
times), and of bytes left over at the end, the first and last record times, and what
masking replaced. At most 200,000 records per file are sent; past that, or
past the time limit, the summary says so. Nothing else of the files is sent.
`btmp`'s user field is where a password typed at the login prompt by mistake
ends up, so it is sent only when it names an `/etc/passwd` account, and is
otherwise replaced by `[MASKED:unknown_user]` (counted in the summary) — the
same rule masking applies to failed-login names in the authentication logs.
`wtmp` records successful logins, whose names are kept. The SQLite login databases of newer systems
(`/var/lib/wtmpdb/wtmp.db`, `/var/lib/lastlog/lastlog2.db`) are described
(`login_database`), not yet read; the report's coverage says so when a server has the first.

## `crash_dumps`

**Why:** core dumps of network-facing services (§8.1).

**Sends:** a directory walk (see "Directory walks") of
`/var/lib/systemd/coredump`, `/var/crash` and `/var/lib/apport/coredump`:
names, owners, sizes and times only. Nothing is read or hashed: a core dump
or an apport report holds the crashed program's memory.

## `kernel_modules`

**Why:** out-of-tree, unsigned or proprietary modules, and the
module-loading policy (§8.1); a rootkit's module shows here unless it hides
itself, which the kernel's taint flags may still reveal.

**Reads:** `/proc/modules`, each module's `/sys/module/<name>/taint`, and
`/sys/module/module/parameters/sig_enforce`,
`/proc/sys/kernel/modules_disabled`, `/sys/kernel/security/lockdown` and
`/proc/sys/kernel/tainted`. **Sends:** a `kernel_module` record per module
(name, size, reference count — -1 while unloading — the modules using it,
state, taint flags, and `transition`: loading or unloading) and
a `module_policy` record. Load addresses are left out: they would reveal the
kernel's memory layout. A line that doesn't parse is counted
(`unparsed_line`), not sent. If `/proc/modules` can't be read, the module
ends with an error.

## `package_verify`

**Why:** system programs and libraries replaced or changed since their
package installed them: `ps`, `ls`, `ss`, `sshd`, `login`, `sudo`, `su`,
PAM modules, the dynamic loader (DESIGN.md §8.5).

**RHEL family** (rpm's SQLite database is present): no rpm command is run.
Running `rpm -Va` as root makes SQLite open the database's `-shm` and `-wal`
files for writing — a change to the server, which the read-only proof caught
— so the collector does rpm's checks itself. It opens `rpmdb.sqlite` in
SQLite's `immutable` mode (no locks, no `-shm` or `-wal` created), reads each
package's header (bounds-checked: a damaged header is counted, not
followed), and for every installed file compares the digest (in the
package's own algorithm), the mode (type and permission bits, so an added
set-user-ID bit shows), the owner and group (by name, as rpm does, through
`/etc/passwd` and `/etc/group`) and a symbolic link's target, honouring
each file's verify flags: `%ghost` files are skipped, a missing `%missingok` file is
fine, files not installed (excluded documentation, another architecture)
are left out. Critical paths go first, as for dpkg. rpm can leave its newest
installs in SQLite's write-ahead log (`rpmdb.sqlite-wal`), which an immutable
read doesn't see: AlmaLinux 10's cloud image comes that way. So where that log
isn't empty it's read too, as `software` reads dnf's (below): applied in
memory, checked by SQLite's own checksums, with nothing written. It's left out
when it can't be read whole (over 128 MB with the database, damaged, or
changing meanwhile), and where SQLite would take it otherwise than this
reader does: another page size, an index (`-shm`) that counts other
transactions or says the database already has pages it doesn't, a table that
isn't rpm's own. The summary says so
(`wal_pending`): recently changed packages may then look changed. The database directory is listed first
(`checksum_store`: names, sizes, times; the database is large and changes
on every install, so it isn't hashed). File capabilities (rpm -V's `P`)
are compared too: the file's `security.capability` attribute, decoded (see
`system_files`), against the capabilities rpm recorded; an attribute that
can't be decoded is reported as a difference.

**Ubuntu** (dpkg's status file is present): lists `/var/lib/dpkg/info` with
the SHA-256 of every file in it, and dpkg's status file (which holds the
configuration files' checksums) with its SHA-256 (`checksum_store`), then
computes each
package file's MD5 and compares it with dpkg's `.md5sums` lists, programs,
PAM modules, the loader, libc and OpenSSH's helpers first, so a short time
limit still covers what an intruder replaces. Data that runs nowhere —
documentation, man and info pages, locales, icons, fonts, time-zone data,
firmware — is checked for presence but not hashed (`not_hashed` in the
summary; on rpm systems its mode and owner are still compared): on a server
it can be gigabytes, and hashing it would use the time limit up first.
Kernel modules are code and are hashed. Diverted files are checked where `dpkg-divert`
moved them. A file left out on purpose by dpkg's `path-exclude` options
(minimised images skip documentation this way) is counted as excluded, not
missing. Configuration files are compared with the checksums in dpkg's
status file and reported apart (`conffile_changed`), since most changes are
administrators' edits. **Sends:** only the differences
(`package_file_changed`: changed, missing or unreadable, with the package; changed, with what
it is now, for one that isn't a regular file any more)
and a `package_verify_summary` (packages, files, how many of the critical
ones were checked, results, whether time ran out, and `complete`: false
when any package's files went unchecked — a checksum list unreadable,
refused or cut short, a malformed list line or rpm header, the status file
cut short or refused, the entry limit of 500,000 files or the time limit
reached). dpkg's own lists and status file are read under the protection
rules too: one hard-linked to a protected file is neither read nor hashed. An unreadable status file ends the module with an
error. Every file is hashed under the protection rules: a list naming a
protected file, a history file or a hard-linked file (or a diversion
leading to one) gets `refused`, and the file is not read. A hard-linked file of
root's that lies in `/usr`, also by a link such as `/bin`, is hashed. `%config` files on
RHEL are reported the same way as dpkg's configuration files. No file
content is sent.

**Arch family** (pacman's database, `/var/lib/pacman/local`, is present):
no pacman command is run. The collector does `pacman -Qkk`'s checks itself
from each package's folder: `desc` (name, version, dates, how pacman
validated it), `files` (only its `%BACKUP%` section is used) and `mtree`
(gzip). Each file's type, mode, owner and group (as numbers, as pacman
records them), a symbolic link's target and the file's SHA-256 (MD5 for an
old package that recorded only that) are compared, critical paths first and
data not hashed, as for dpkg. A directory several packages share is checked
once. A file the package backs up, or one `pacman.conf`'s `NoUpgrade` names,
is a configuration file, reported apart (`conffile_changed`). A missing file
that `NoExtract` names was never installed and is counted as excluded. The
database is listed two levels down with the SHA-256 of every file in it
(`checksum_store`). Every folder and list is treated as possibly planted:
- a folder that is a symbolic link, or whose name pacman wouldn't give, is
  not read;
- a list hard-linked to a protected file is neither read nor hashed;
- `desc` is read up to 256 KiB, `files` up to 32 MiB and `mtree` up to
  32 MiB decompressed, one line at a time (a line over 64 KiB is skipped);
- `mtree` parsing keeps only the keywords the check uses, stops at the
  500,000-file limit and watches the time limit;
- a name pacman would never install (a NUL, an empty, `.` or `..` part) is
  a malformed line.

A folder not read, or a list that is unreadable, refused or cut short, is
named in the summary (`lists_unreadable`, `lists_truncated`). Those, a
malformed line, and a file with no checksum (`no_digest`) make `complete`
false. A package folder whose `files` can't be read is not checked at all,
since its configuration files couldn't be told from its programs.

When every file was checked, the collector also sends what packages declare about their files'
modes and owners beyond their lists (`declared_state_file`). Postfix's `/etc/postfix/postfix-files`
and each systemd-tmpfiles file in `/usr/lib/tmpfiles.d` that is exactly its package's, by the
SHA-256 the package lists, is sent with its package and, for each line, only the fields the check
reads: type, path, mode, user and group, never the argument, where a secret could be. Every other
tmpfiles file in `/etc/tmpfiles.d`, `/run/tmpfiles.d`, `/usr/local/lib/tmpfiles.d` and
`/usr/lib/tmpfiles.d` is sent with each line's type and path only, since systemd-tmpfiles uses
the first line for a path and an administrator's may come first; one linked to `/dev/null` is sent
empty (it hides the package's file of that name). A file that couldn't be read, is over 256 KiB,
or has a line over 512 characters, and a folder that couldn't be listed or the time limit, is sent
as `unreadable`: the check then explains nothing from tmpfiles. At most 20,000 lines in all. Each
mode, owner or group difference also carries the file's whole state now (`now_mode`, `uid`,
`gid`), which a declaration must match all of, and whether it has an access list
(`access_list`, the presence of the `system.posix_acl_access` attribute; its entries aren't
sent; `null` when that can't be read, or the file system keeps no such lists).

On the RHEL family, when a package's folder has another mode than the package's, the collector
sends what that package's own services say of their folders (`package_service`): each unit in
`/usr/lib/systemd/system` that is exactly its package's, by its SHA-256 (or longer) digest in rpm's
database, with its package and the lines of its `[Service]` section that set `StateDirectory`,
`CacheDirectory`, `LogsDirectory`, their modes and `DynamicUser`. At most 200 units. systemd gives
those folders the mode the unit asks for at each start, whatever the package ships.

**Limit: the checksums live on the same server.** rpm's database, dpkg's
lists and pacman's are all files root can rewrite along with the program they
describe, so a clean result means "unchanged, or changed and covered up",
not "proven untouched". The `checksum_store` listing makes a rewrite visible
against the baseline (a changed hash or change time), and on a first check
a list changed long after its package's other files stands out. Comparing
against the vendor's signed packages is planned for a later version.

## `system_files`

**Why:** set-user-ID and set-group-ID files, file capabilities such as
`cap_setuid`, and executables in system directories that no package
installed (DESIGN.md §8.5).

**Walks** (see "Directory walks") `/usr`, `/usr/local`, `/bin`, `/sbin`,
`/lib`, `/lib64`, `/opt`, `/etc` and `/boot`, each once: a directory that
links into one already walked (merged `/usr`) isn't walked again. Only these
system directories: set-user-ID files elsewhere (`/var/tmp`, `/dev/shm`,
homes, `/srv`) are the "files in unusual places" module's (Phase 1 plan,
1.5). The one mount it goes into is `/boot/efi`, where many servers have the
firmware's start-up disk, and only when it's a local disk's file system (FAT,
exFAT, ext, XFS, Btrfs); the summary says whether it did (`entered`). Any
other mount, on it or inside it, is left out and counted as anywhere. Files under
`/boot` that no package installed aren't reported, but for the start-up programs
below. The start-up files a
package installed there are compared with that package by `package_verify`. For every
regular file it reads the `security.capability` extended attribute (kernel
metadata, read with `getxattr`; no `getcap` is run) and decodes it —
revisions 1 to 3, with a revision-3 attribute's user-namespace root id —
into `cap_to_text`'s form, e.g. `cap_net_admin,cap_net_raw=ep`. Which
package installed each file comes from dpkg's `.list` files (and its
diversions), rpm's database, or the `%FILES%` section of pacman's `files`
lists, read under the same limits as `package_verify` (only names and paths
are read); paths are
mapped through the links of merged `/usr` (and Fedora's `/usr/sbin` →
`bin`, and `/opt` and `/usr/local` moved under `/var` on image-based
systems), so a package's `/bin/ls` and the walk's `/usr/bin/ls` are the
same file. A diversion moves the original package's file aside: that
package owns the diverted-to path, and the file now at the original path
belongs to the diverting package only if that package's own list names
it — after a local diversion (`dpkg-divert --local`) it belongs to no
package, so a replacement dropped there shows; records of a diverted path
carry `diverted_by`. Package ownership is loaded within 40% of the module's
remaining time; if it fails (a damaged rpm database, no `sqlite3` module)
or runs out of time, set-user-ID and capability files are still reported,
without packages, nothing is called unowned, and the summary says why
(`owners_problem`).

**Sends**, for interesting files only — ordinary ones are counted, not
listed:
- `privileged_file`: a set-user-ID or set-group-ID file, a file with
  capabilities, or one whose capability attribute can't be decoded;
- `unowned_executable`: an executable (any execute bit) or a shared
  library (`*.so`, `*.so.N` in a library directory, whatever its mode: a
  library planted for `ld.so.preload` is usually 0644) that no package
  installed, in a program or library directory (`bin`, `sbin`, `lib*`,
  `libexec`, under `/` or `/usr`) or in `/usr/local` or `/opt` (marked
  `local`: administrators' own software lives there, so it is reported
  apart);

each with the walk's metadata, the owning package (or none), the
set-user-ID and set-group-ID bits, the capabilities, and the SHA-256 of
files up to 8 MiB, hashed under the protection rules for walked files (no
hard-linked file is hashed). A capability attribute that can't be read
(other than "none set") or decoded is a finding itself. At most 10,000 of
each kind are sent (a flood of one kind can't crowd out the other); past
that they are counted (`dropped`). A `system_files_summary` gives the
counts, which package manager said who owns what and whether its lists were
complete, the mapped directories, and whether a limit — the walk's entry or
time limit, or the findings limit — cut the pass short. With no package
manager, nothing is called unowned.

**Start-up programs** (from 0.3.14 on). The firmware starts programs from the start-up disk, in
`/boot/efi`, `/efi` or `/boot` (the one with an `EFI` folder), and can be told to start one anywhere on
it. Ubuntu's packages put copies of theirs there, and
Arch builds its own, so no package owns them. A `start_program` record gives each such program's
size and SHA-256, whatever its name (by its first two bytes, `MZ`), and whether an installed
package has the same file elsewhere (`packaged`), such as `/usr/lib/shim` on Ubuntu. Each `grub.cfg`
in the `EFI` folder is sent the same way, never its text (`settings`), even if a package lists it: on
Rocky Linux one does, with no content to compare. At most 200 are sent, and 2 GiB hashed in all. First, a
`start_programs_summary` names the disks looked at, says whether something is mounted there
(`mounted`), and whether the package lists were whole. Last, `start_programs_done` says whether all
was looked at. On an rpm or a pacman system, the kernels in `/boot` (`vmlinuz…`) are sent too, as the
package has nothing to compare them with. Each should be a copy of its package's in `/lib/modules`.
For one that is a link, it's the file it leads to that is hashed. A `grub.cfg` there that only
hands over to another one is sent with the disk and the file it names (`starts`). A disk that isn't connected isn't looked at, as looking would connect it.

**Limit: the start-up archive.** The archive of files the kernel starts with (the initramfs) isn't
compared. Each server builds its own at every kernel update, so no copy tells what it should be.

For each file in a PAM module directory, a `pam_module_owner` record names
the package that owns it and, where dpkg's list name or rpm's header gives
one, that package's architecture (at most 2,000), and a `pam_owners_summary`
always follows, saying whether the owners are complete. These are the
server's own claims: the controller uses them only to find the distribution's
official package and compare a changed module against it (#189), never as
evidence.

In the same way, a `config_file_owner` record names the owner of each config and
start-up file a package installed in the places the PAM, persistence and network
modules read under `/etc`: `/etc/pam.conf`, the cron, start-up, package-manager
hook and network files they name, and anything below `/etc/pam.d`,
`/etc/systemd`, `/etc/xdg/systemd`, `/etc/environment.d`, `/etc/tmpfiles.d`,
`/etc/modules-load.d`, `/etc/modprobe.d`, `/etc/binfmt.d`, `/etc/udev`, `/etc/security`, and
their cron, start-up, hook and firewall directories, PAM's vendor folders `/usr/lib/pam.d` and
`/usr/etc/pam.d`, and the vendor places of systemd's read since 0.3.12, except its units in
`/usr/lib` (at most 4,000; directories themselves aren't sent, nor a
name no file can have). A
`config_owners_summary` always follows. They serve the same purpose for changed
config files (#250).

An `unowned_boot_files` record names the files in `/usr/lib`'s `tmpfiles.d`,
`modules-load.d`, `modprobe.d` and `binfmt.d` that no package owns, or whose package has no
checksum for them in dpkg's or pacman's lists (at most 200), and says whether that list is
complete. The files in `/usr` that links in the system's unit, cron, start-up
and hook folders lead to are looked up the same way: `linked` names those with such an owner, and `linked_unowned` those without (at most
200 each). What a home's link leads to isn't looked up.

A `repository_file_owner` record does the same for each repository file a package
installed in the places the software module reads (at most 500; not a file elsewhere that
only an `Include` in `pacman.conf` names), and a `repository_owners_summary` always follows.

## `unusual_files`

**Why:** files in the places intruders use: tools dropped in scratch
directories, web shells, back-dated files, names chosen to pass for system
ones, and set-user-ID or capability files outside the system directories
(DESIGN.md §8.6).

**A start-up image being built:** a kernel update, and the first boot of a
RHEL-family server, build one with `dracut`, `mkinitramfs` or `mkinitcpio`,
which unpacks a small system in `/tmp` or `/var/tmp` (programs, `init`, device
nodes) and removes it at the end. While root runs one of them, the walks wait
for it, up to a minute and at most a quarter of the collection's remaining
time; an `image_build` record says how long, and whether it finished. Whatever
is there afterwards is sent as ever, so nothing is hidden by such a name. A
build that takes longer, or starts during the walk, is still listed.

**Walks** (see "Directory walks") — the scratch places and `/dev` within a
quarter of the module's remaining time, then the web roots within half of
what is left, then the privileged search with the rest, so no search can
use up another's time; one that runs out of its share stops there
(`phase_time_limit`) and the next still runs:
- `/tmp`, `/var/tmp` and `/dev/shm`: every entry is sent (`unusual_file`);
- `/dev`: only what doesn't belong — regular files, and hidden directories,
  links, device nodes, pipes or sockets (a copy of `/dev/mem` named `.m`);
- web roots, with the folders `web_first` names (the packs' version
  folders) walked first (collector-protocol.md): the host's own list
  (`checker hosts add --web-root`), or by default `/var/www`, `/srv/www`,
  `/srv/http` and `/usr/share/nginx/html` (Phase 1 decision 3; a
  `web_roots` record says which). Only files a web server could run — a
  script extension anywhere in the name, since Apache
  runs `shell.php.jpg` when a handler maps `.php` (`.php`, `.phtml`,
  `.phar`, `.shtml`, `.cfm`, `.jsp`, `.asp(x)`, `.cgi`, `.pl`, `.py`, `.sh`
  and the like) — executables, set-user-ID or capability files, devices,
  pipes and sockets, hidden files and directories, and every link (one
  leading out of the web root, shared hosting's `root.txt -> /`, and one
  inside it, which the controller follows to tell what the web server
  serves: `public/bundles/x -> ../../vendor/…`; an upload can't make a
  link) are sent (`web_file`); everything else — uploads, whose names can be
  personal — is only counted (`not_listed` in the walk summary). Hidden
  data files (`.env`, `.htpasswd`, `.user.ini`) are listed but not hashed:
  a short secret's hash could be guessed. Each site's `.user.ini` and
  `.htaccess` found there (up to 500 per web root) is then read for its
  PHP settings alone (plan 4.4c): a site can set a threat pack's
  mitigation back for itself there. From `.user.ini` only directive lines
  are sent (as from php.ini, the same secret-named values masked whole; no
  `[section]` lines); from `.htaccess` only `php_value`, `php_flag` and
  their `php_admin_` forms, and `SetEnv PHP_VALUE` / `PHP_ADMIN_VALUE`,
  masked — each secret-named setting's value whole, inside a `PHP_VALUE`
  too. Another directive naming `PHP_VALUE` (`SetEnvIf`, `BrowserMatch`,
  `ProxyFCGISetEnvIf`, a rewrite's `E=` flag) is sent only as a marker
  naming the directive (`[PHP_VALUE set by SetEnvIf: not read]`), none of
  its arguments; rewrite rules, authentication lines and every other line
  are left out. These are the only file contents read in a web root, and
  only under the rules for walked files (no hard link, nothing inside a
  home kept out — www-data's home is often `/var/www`, kept out if a
  shell history file is there), and only the very file the walk listed:
  the file opened must have the walked inode on the root's filesystem, so
  a folder swapped for a link afterwards leads nowhere. A link named
  `.user.ini` or `.htaccess` is counted, never opened. One not read — a
  link, a refusal, a path that masking would change (a source's path is
  sent as it is), more than 500, a walk of the root not whole, a root not
  examined, or time running out — is reported (`site_php_partial`), and
  the PHP settings count as incomplete; a `site_php` record says every
  web root was gone through (a collection without one, from an older
  collector, read no site files);
- every other top-level directory the system walk (`system_files`) doesn't
  cover — `/var`, `/home`, `/root`, `/srv`, `/run`, `/mnt`, `/media`, and
  whatever else is there (`/data`, `/app`, `/.x`) — and the files directly
  in `/`, `/proc` and `/sys` excepted: only set-user-ID, set-group-ID and
  capability files and device nodes (`privileged_file`). Places listed
  whole above are skipped; one listed only in part (cut short by a limit)
  is searched again. Container storage (`/var/lib/docker`,
  `/var/lib/containers` and the like: whole container filesystems, left for
  the container checks) is skipped only when a container runtime is
  installed; without one those are ordinary directories.

Each entry sent carries the walk's metadata and, where they apply: name
flags (`hidden`, `dots_or_spaces_only`, `leading_or_trailing_space`,
`control_characters`, `non_ascii`, `kernel_thread_name` such as
`[kworker/0:1]`, `system_name` such as a `sshd` in `/tmp`); `kind` (`elf`
or `script`, from the first four bytes — the only content read, under the
protection rules for walked files); `changed_after_modified_seconds` when
the change time is more than a day after the modification time (a file
whose modification time was set back); `time_out_of_range` with the raw
seconds when a time is outside any date's range (anyone can set one in
`/tmp`; it never stops the walk); the set-user-ID and set-group-ID
bits and capabilities; and the SHA-256 of runnable files (ELF, `#!`
script or an execute bit; in web roots every listed file) up to 8 MiB,
hashed under the protection rules for walked files. Because anyone can name
a file here, each path and link target is masked like log text (a file
named after a password or token) — and so is error text that repeats them
— with what was masked counted on the entry. Files over 8 MiB are not
hashed, and say so. No file contents are sent, except the PHP setting
lines of `.user.ini` and `.htaccess` above.

## `processes`

**Why:** what is running now: reverse shells, miners, implants running from
deleted or memory-only files, injected libraries, unexpected listeners,
packet sniffers and connections, and processes hidden by a user-space
rootkit (DESIGN.md §8.7).

**Reads** `/proc` (kernel memory; nothing on disk), in four parts, each
with its own share of the module's time — the table of mounts at most 10%,
the listing at most 40% of what is left, the hidden-process probe at most half of what is left, the sockets the rest —
and writes a `process_summary` however far it got. It **sends**:
- a `process` record for each process: PID, parent, state, real, effective,
  saved and filesystem user and group IDs, the login UID it descends from
  (`/proc/<pid>/loginuid`), threads, CPU seconds, start time,
  the executable (`exe_deleted` when its file has been deleted, `exe_memfd`
  when it runs from memory only; `kernel_thread` or `exe_unreadable` when
  there is none to read), working directory, root (a `chroot` or container
  shows), the cgroup (which service or container), the network namespace,
  the command line — masked (Phase 1 decision 2), with every control
  character made a space first, as one line, with its argument count — and,
  of its environment (read to its end, up to 16 MiB, `environ_truncated`
  past that), only `LD_PRELOAD`, `LD_LIBRARY_PATH` and `LD_AUDIT`, masked;
  nothing else of a process's environment leaves the server. Executable
  mappings from deleted files, memory-only files or scratch places are
  listed (`suspicious_mappings`, up to 20): a library injected with `dlopen`
  or `ptrace` shows there, not in the environment. Its open files are
  counted by kind (file, socket, pipe, memory-only, anon_inode, unreadable;
  at most 100,000 looked at, `fds_truncated` past that or at the deadline);
  the kinds of its standard input, output and error are given
  (`std_streams`, with the socket's inode: a shell talking to a socket is a
  reverse shell); and the interesting ones listed (up to 200): deleted
  files, files in `/tmp`, `/var/tmp` or `/dev/shm`, and memory-only files.
  Reading a process's command line, environment or mappings waits on its
  memory lock, which a process stuck on a hung network or FUSE mapping can
  hold for ever: each such read gets two seconds in a helper thread, and a
  blocked one is abandoned and marked (`memory_reads_blocked`); after eight,
  no more are tried. The name, executable, directories, cgroup and paths are
  masked like log text too. `/proc`'s links are read as text, never
  followed, so a target on a network drive is still recorded;
- a `socket` record for each TCP, UDP, raw and packet socket (IPv4 and
  IPv6), read from every network namespace in use (through one process in
  it — so containers' sockets show): addresses and ports (for packet
  sockets: type, ethertype, interface), TCP state, owner, namespace, and the
  processes holding it (matched by inode through their open files);
  `unmatched_sockets` counts socket inodes held by processes but in no table
  read (unix, netlink and the like). Tables are read up to 16 MiB each;
  `sockets_truncated` in the summary says if one was cut;
- a `system_mount` record for each place with something mounted on, in or over
  the system's own folders (`/usr`, `/bin`, `/sbin`, `/lib…`, `/etc`, `/boot`,
  `/efi`, `/opt`, cron's and at's jobs, the package manager's database, the
  logs in `/var/log`, the databases of logins and of dnf's history, the list of
  users whose services start without a login, the folders in `/run` that systemd
  and udev read) or the kernel's lists that this collector reads in `/proc` and
  `/sys`: where, what is seen there (its folder and file system type, masked
  like log text), how many mounts there are, whether that is a local disk's own
  file system or a loop device, whether it is connected when it's used, and
  whether a `proc` or `sysfs` there isn't the server's own: one without the
  kernel's lists (`subset=pid`), or another copy than the one at `/proc` or
  `/sys`, such as a network namespace's. At most 1,000 mounts are looked at.
  Never the name of the disk or the network drive;
- a `process_summary`: whether the listing finished, counts (processes,
  processes gone mid-run, threads, sockets), the network namespaces seen,
  processes with a mount over their folder (`covered`), whether the table of
  mounts was read whole and each of those processes sent
  (`mounts_complete`; if not, the report says so), whether every mount in the
  system's places was sent (`system_mounts_complete`),
  the kernel's own count of tasks (from `/proc/loadavg`) to set against the
  threads found — meaningful on a host, not inside a container, where
  `/proc/loadavg` still counts the whole host's tasks — and the
  hidden-process probe's coverage.

**Hidden processes.** A user-space rootkit hides a process by hooking the
listing of `/proc` (`readdir`), which `ps` and the collector's own Python
both use, but a direct lookup of `/proc/<pid>` still answers. So the
collector looks up every PID up to the larger of the kernel's `pid_max`
and 4,194,304 (the 64-bit limit: root could lower `pid_max` after starting
a process above it), skipping listed PIDs and thread IDs. A candidate is
reported (`hidden_process`, with the process's details, before the sockets
are read so its sockets name it) only if, at a re-check, it still exists,
is still missing from a fresh listing, is a process rather than a thread,
and started before the first listing — so a short-lived process started
meanwhile is never one. `ps` itself is not run: it isn't on the command
allow-list, and it would be fooled the same way.

**Processes hidden by a mount.** Someone with root can mount an empty folder,
or another process's, over `/proc/<pid>`. The process is still listed, but
`ps`, and the collector, then read what lies on top. The kernel's table of
mounts shows it, so the collector reads that table (`/proc/<pid>/mountinfo`,
by its own PID, as the link `/proc/self` can be mounted over)
first, to its end, in at most a tenth of the module's time, and looks for
mounts on or in a process's folder. Such a process's record has `covered`:
where the mount is, what is mounted there (its folder and file system type,
masked like log text) and how many there are. Only its PID is sent with
that, and nothing in its folder is read, even when only one file there is
covered: it would be what someone chose to show, and a pipe mounted there
could hold up the rest. So a socket such a process holds is listed without
it. What lies under the mount isn't looked at, as that would take a change to
the server's mounts.

**Files hidden by a mount.** The same table shows mounts over the system's
folders, whose files nothing on the server then sees, and over the kernel's
own lists, such as `/proc/modules`. Their records (`system_mount`) come from
the table alone: nothing under or in such a mount is opened for it. Of several
mounts at one place, the one on top is told by the kernel's numbers for them:
a mount that was moved there keeps its earlier line in the table. A folder
mounted over itself hides nothing and isn't sent.

The collector opens its own copy of the table once, before anything else, and reads that one each
time. Something mounted over its folder in `/proc` later can't show it another table. It also checks
that the file is the kernel's, and this process's. If not, the list counts as not read whole.

A walk that leaves a network drive, an automounted folder or another file
system out names the first 50 such folders in its summary (`left_mounts`), and
those of them that are in the system's folders by the name the kernel's table
has for them, with links followed (`left_system_mounts`). A
Btrfs subvolume in the system's folders has a device number of its own, but it
is no mount, and no table lists it. So the walk opens the folder, and enters it
if the kernel says it is in the same mount (`/proc/<pid>/fdinfo`).

**Limit: kernel rootkits.** A rootkit loaded into the kernel can hide a
process from the direct lookup too, so "no hidden processes found" means
none hidden from `/proc`'s listing or by a mount, not proof that nothing is hidden. Such a
rootkit's traces, where it leaves any, are in `kernel_modules` (the
kernel's taint flags, unsigned or out-of-tree modules) and
`system_journal` (module loads).

## `network`

**Why:** check 8.8 (network and data transfer): resolver and hosts changes,
firewall changes, promiscuous interfaces.

**Reads:**
- `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf`,
  `/etc/hosts.allow`, `/etc/hosts.deny`, as masked text;
- firewall configuration, as masked text: `/etc/nftables.conf`,
  `/etc/sysconfig/nftables.conf`, `/etc/nftables.d`,
  `/etc/sysconfig/nftables.d`, `/etc/firewalld` (three levels), ufw's
  files under `/etc/ufw` and `/etc/default/ufw`, `/etc/iptables/rules.v4`
  and `rules.v6`, `/etc/sysconfig/iptables` and `ip6tables`;
- per interface in `/sys/class/net` (at most 256): its name (bytes that
  aren't UTF-8 escaped), flags (promiscuous), state, type, whether it is a
  bridge or a bridge port, and its received and sent byte counters. Not its
  hardware (MAC) address;
- `/proc/net/route` and `/proc/net/ipv6_route` (up to 1 MB and 2,000 lines
  each; `truncated` says when cut);
- the server's own addresses, for the outside port scan: global IPv6
  addresses from `/proc/net/if_inet6` (each with its prefix, scope, flags and
  interface name; not loopback or link-local ones, which nothing outside can
  reach) and IPv4 addresses outside 127.0.0.0/8 and 169.254.0.0/16 (loopback
  and link-local) from `/proc/net/fib_trie`
  (each `/32 host LOCAL` entry; up to 4 MB read), at most 1,024 of each;
  `truncated` says when cut;
- the kernel load balancer's (IPVS) virtual services, `/proc/net/ip_vs`, as
  lines (up to 1 MB and 20,000 lines; `truncated` says when cut), only when
  it is loaded: a port it serves answers with no listener of the server's own;
- whether a firewall is loaded: nf_tables (`/sys/module/nf_tables`, or
  built into the kernel per `modules.builtin`), nft_compat
  (`/sys/module/nft_compat`), and legacy tables
  (`/proc/net/ip_tables_names`, `ip6_tables_names`);
- fail2ban's own log, `/var/log/fail2ban.log` and its rotated copies (`.1`,
  `.2.gz`, dateext names such as `-20261130` or `-2026-11-30`; regular files
  only, never through a link), within
  the look-back window and a day, in its own share of the module's time (half
  of what is left): each start and stop of its server, and each ban, restored
  ban and unban, whatever the jail is called, as `fail2ban_entry` records with
  only the time, the jail (a plain name only: letters, digits, `.`, `_`, `-`,
  up to 64), fail2ban's process id, which of those it was, and the file it came
  from (the newest 20,000). **Never an address**: the line is parsed on the server and nothing
  else of it is sent (decision 5 of
  `plans/f2b-table-after-reboot-plan-2026-11-30.md`, John, 2026-11-30).
  fail2ban writes the server's local time; the collector reads it in the same
  zone and sends it as UTC too. In an hour that happens twice (the clocks going
  back) the later reading is sent, with `time_uncertain`. Up to 256 MB of each
  file is read, decompressed, and 512 MB in all; a line longer than 4 KB is
  skipped whole, so no piece of one is ever read as a line of its own. Then one
  `fail2ban_log` says which files were read, from when the entries are complete
  (`complete_from`: the oldest line read, the window's start, or the oldest
  entry kept, whichever is latest), and whether any file was cut short, couldn't
  be read, or ran out of time, or a numbered copy is missing from between others
  (`cut`, `missing`; only copies numbered up to 1,000, well above any usual
  `rotate`, are counted: a larger number, as a `.%Y%m%d` dateformat gives, is
  read but not counted, and no gap is looked for above 1,000). With no log, `files` is empty. Why: fail2ban makes its
  nftables table at its first ban, so after a reboot the table is missing until
  something is banned; this tells that apart from a table deleted
  (`net.config`'s `f2b_after_reboot`);
- fail2ban's own database, `/var/lib/fail2ban/fail2ban.sqlite3` (a regular
  file only, never through a link), opened immutable and read-only as rpm's is
  (no locks, no `-wal`, `-shm` or journal file, nothing written; SQLite's open
  can update its access time): only the newest `timeofban` in its `bans` and
  `bips` tables (tables, not views a crafted file could put there), as one
  `fail2ban_db` record with whether it was found and read, and `pending` when a
  non-empty `-wal` or `-journal` file beside it may hold changes this read
  doesn't see. **Never an address**, nor any other column (decision 8 of
  `plans/f2b-table-after-reboot-plan-2026-11-30.md`, John, 2026-11-30). Why:
  fail2ban records each ban there as well as in its log: a second record.

**Runs** (decision 2 of the Phase 2 plan), only for a firewall that is
already loaded, so listing it never loads a kernel module:
- `nft list ruleset` and `nft -j list ruleset` when nf_tables is loaded, both,
  because neither is enough: text has what JSON leaves out (iptables-nft rules'
  arguments), and JSON can't be fooled by a comment printed raw. The JSON is read
  only up to 8 MB (parsing takes 12 to 20 times that in memory on the server), and
  anything wrong with it leaves only the text, which is noted. Both include iptables-nft
  rules (ufw, Docker: nft_compat loaded). Printing those asks the kernel
  about the xtables extensions they use, so it was measured first: on
  Ubuntu 22.04, 24.04 and 26.04 with ufw and Docker running, 45 listings
  with `nft`, `iptables-nft-save` and `ip6tables-nft-save` loaded no
  module (plan 2.4b), and the read-only proof keeps checking it (on the
  Ubuntu images; Docker on RHEL-family hosts also uses iptables-nft, which
  the proof doesn't run there: Rocky and Alma are proved with firewalld's
  native nftables). A set
  with more than 50 elements or lines (a fail2ban or CrowdSec blocklist) is
  sent as its element count and a SHA-256, never element by element. Every line
  (text) or string value (JSON) sent or hashed is masked first;
- `iptables-legacy-save` / `ip6tables-legacy-save` when legacy tables
  exist.

A command that can't run (`command_unavailable`), fails
(`command_failed`: the other listings still run) or ends inside a set
(`set_unterminated`) leaves only the `firewall_rules` section incomplete.
The read-only proof enables ufw and runs a Docker container on the Ubuntu
images (Rocky and Alma run firewalld), and checks that no firewall module
is loaded or unloaded during any collection.

## `logging_state`

**Why:** check 8.10 (anti-forensics): cleared or truncated logs, stopped or
reconfigured logging and audit, SELinux and AppArmor turned down.

**Reads:**
- a manifest of `/var/log` (three levels, at most 5,000 entries, breadth
  first with `audit` and `journal` first, so a cut-short listing keeps
  them): each entry's name, type, size, inode, times and link target, and when
  each file was created (`created`, from `statx`, empty where the filesystem
  doesn't keep it, and on an overlay filesystem, where a file's first write
  changes it).
  **Never a log's contents** through this module;
- journald, rsyslog, auditd and SELinux configuration as masked text:
  `/etc/systemd/journald.conf`, `/usr/lib/systemd/journald.conf` and the
  drop-ins in `/etc`, `/run` and `/usr/lib`, `/etc/rsyslog.conf` and
  `rsyslog.d`, `/etc/audit/auditd.conf`, `audit.rules` and `rules.d`,
  `/etc/selinux/config`;
- from `/var/log/audit/audit.log` and up to four rotated copies, within the
  look-back, **only** the records about the audit system and SELinux
  themselves: `CONFIG_CHANGE`, `DAEMON_START`, `DAEMON_END`,
  `DAEMON_ABORT`, `MAC_STATUS`, `MAC_POLICY_LOAD` (with or without
  auditd's `node=` prefix, which is dropped), matched at the start of the
  record only; the newest 2,000 kept (rotated files read oldest first, so
  a flood of earlier records can't push the latest out), at most 64 MB
  read, each line masked and cut at 4 KiB. Never the commands, logins or
  file accesses audit also records;
- SELinux's mode (`/sys/fs/selinux/enforce`) and AppArmor's loaded
  profiles, by name and mode (`/sys/kernel/security/apparmor/profiles`, at
  most 5,000).

## `software`

**Why:** check 8.11 (software changes): packages installed or removed,
repositories and signing keys added, attack tools and compilers appearing,
packages installed system-wide by hand.

**Reads:**
- the installed packages (at most 20,000): from rpm's SQLite database,
  read with its write-ahead log as `package_verify` reads it (no locks, no
  `-shm` or `-wal` file made; `packages_pending` says when the log couldn't
  be read, so its changes aren't seen), name, version-release (with its epoch),
  architecture and install time; and from dpkg's status file, where there
  is one too, name, version and architecture, with the modification time
  of the package's file list in `/var/lib/dpkg/info` as its install time;
  and from pacman's database, where there is one, name, version (with its
  epoch), architecture, install and build times, how pacman validated it
  (`validation`: `pgp` for a signed repository package, `none` for one
  built on the machine, such as from the AUR) and its install reason
  (`reason`: 1 when installed as another package's dependency). The
  packager isn't sent: on a package built on the machine it is whoever
  built it. A folder that can't be read is counted (`malformed_header`);
  the module ends with an error only when there is no rpm, dpkg or pacman
  database at all;
- the package history, for threat packs (plan 4.4: when a fix arrived,
  not only when a package was last updated): dpkg's log
  (`/var/log/dpkg.log` and its rotated copies, `.gz` read here), pacman's
  (`/var/log/pacman.log`, its rotated copies and any `LogFile` pacman.conf
  names; its times carry their offset and are sent as UTC, lines in the
  format before pacman 5.1 are skipped, a copy compressed in a format this
  collector can't open (zstd) is recorded as not examined; pacman doesn't
  log architectures) or dnf's
  history database (`/var/lib/dnf/history.sqlite`, opened immutable like
  rpm's), going back 400 days or the look-back window if longer, the
  newest 20,000 changes: each install, upgrade, downgrade, reinstall,
  obsoleting or removal with its time, package name, architecture and
  versions, as `package_change` records. An update or a downgrade also carries
  the version it replaced. In dnf's history that is the row for it in the same
  transaction, for the same name and architecture (for the name alone if the
  architecture changed). It is left out if there are several such versions, or
  none. A replaced version with no update is sent as a removal, and so is a
  package that dpkg says disappeared (another took over all its files). dpkg's rotated
  logs are read in
  any name logrotate gives them (`.1`, `.2.gz`, `-20261001.gz`) and any
  compression this collector opens. The log's lines are parsed on the
  server and nothing else of them is sent; dpkg's times are the host's
  local time (read in its zone), dnf's are UTC. `package_history_absent`
  says there was none to read. A copy of dpkg's log in zstd, a package log
  that is a link or no regular file, logs rotated while they were read, and a
  change that dnf didn't finish (interrupted, or still at it) and didn't make
  again later, just the same, are recorded as not examined, and the history
  then counts as incomplete. dnf's write-ahead log
  (`history.sqlite-wal`) holds its newest transactions and often stays on
  disk after dnf exits, so it's read too: committed transactions are applied
  in memory, checked by SQLite's own checksums, and read by a small bounded
  reader, with nothing written. What that finds must include everything
  SQLite finds in the file; otherwise, or if the files change meanwhile,
  `package_history_pending` says the newest changes may be missing. So does any
  sign of a commit past where reading stopped. SQLite's own open of the file
  can update its access time, as with rpm's database. Every SQLite
  read of a server's database (this and rpm's) keeps its sorts in memory
  (none spills to a file), runs no functions from the database's schema,
  and checks the deadline while SQLite works;
- repositories as masked text (a password in a repository's URL is
  masked): `/etc/apt/sources.list`, `sources.list.d`, `/etc/yum.repos.d`,
  `/etc/dnf/dnf.conf`, `/etc/yum.conf`, `/etc/dnf/vars`, `/etc/yum/vars`
  (apt's `Dir::Etc::SourceParts` lives in `apt.conf.d`, which `hooks`
  collects); `/etc/pacman.conf` (its repositories in the order pacman
  searches them), `/etc/pacman.d/mirrorlist` and every file its `Include`
  lines name, followed as pacman follows them (each read under the
  protection rules, globs expanded, includes
  inside includes up to pacman's depth of 10, at most 64 files; past that,
  or a file cut short, is recorded as not examined). Then one
  `pacman_repositories` record: the repositories in pacman's order (a
  repository an included file names stands where the `Include` does; a
  repeated name keeps its first place; a section's name is everything between
  its brackets, as pacman reads it; at most 64, with `more` counting the rest,
  and names past 256 characters cut and counted) and each section's
  `SigLevel`, resolved word by word as pacman does (`package`, `package_trust`,
  `database`, `database_trust`: only those it sets), `[options]`' as
  `options`. Gaps in reading pacman.conf are named as the repositories' too;
- signing keys as file facts and SHA-256 only, never their bytes (for a
  link, the SHA-256 of what it points to):
  `/etc/apt/trusted.gpg`, `trusted.gpg.d`, `/etc/apt/keyrings`,
  `/usr/share/keyrings`, `/etc/pki/rpm-gpg`, `/usr/share/pacman/keyrings`,
  and pacman's `pubring.gpg` and `trustdb.gpg` in `/etc/pacman.d/gnupg`
  or the `GPGDir` pacman.conf names. Nothing else in a GnuPG home is read,
  and GnuPG's private keys and revocation certificates
  (`private-keys-v1.d`, `openpgp-revocs.d`, `secring.gpg`) are refused
  however a path leads to them (an `Include`, a `HookDir`, a link, a key
  folder linked elsewhere: pacman's are also protected by inode): pacman's
  keyring holds the machine's own signing key, kept as text with no
  passphrase;
- the names (and, for Python, versions) of packages installed
  system-wide by hand, from their folder names: `*.dist-info` and
  `*.egg-info` in `/usr/local/lib/python3*/dist-packages` and
  `site-packages` and `/usr/local/lib64/python3*/site-packages`, and
  `node_modules` in `/usr/lib` and `/usr/local/lib` (scoped `@org/name`
  packages too).

Each of the three parts (packages, repositories and keys, global
packages) fails alone: a `not_examined` record for its own section, the
others still collected.

## `mail`

**Why:** check 8.9 (outgoing mail): mail sent by web-server accounts,
relays and open-relay settings, volume and queue growth, new recipient
domains.

**Reads:**
- Postfix's and Exim's configuration as masked text:
  `/etc/postfix/main.cf` and `master.cf`, `/etc/exim4/update-exim4.conf.conf`,
  `exim4.conf.template`, `exim4.conf` and `conf.d`, `/etc/exim/exim.conf`.
  Never Postfix's lookup tables (`sasl_passwd` and the rest) or Exim's
  `passwd.client`: they hold passwords and addresses;
- the queue sizes, counted from the spool directories, never by running
  `mailq` and never opening a message: Postfix's `maildrop`, `incoming`,
  `active`, `deferred`, `hold` and `corrupt` under its `queue_directory`
  (from `main.cf`, if it names one plainly, else `/var/spool/postfix`),
  and Exim's messages (`-H` files) in `/var/spool/exim4/input` or
  `/var/spool/exim/input`, at most 200,000 counted each;
- the mail logs within the window: syslog's (`/var/log/mail.log`,
  `/var/log/maillog`) and Postfix's own (`/var/log/postfix.log`), Exim's
  main logs (`/var/log/exim4/mainlog`, `/var/log/exim/main.log`), with
  their rotated copies, last written within the window; and the journal's
  mail facility (`SYSLOG_FACILITY=2`), with the same fields as
  `auth_journal`.

**Addresses (policy §7):** only Postfix's lines (`postfix/…`) and Exim's
are sent, from the syslog files and the journal alike: the mail logs'
other writers (Dovecot, spam filters) log user names and subjects in their
own ways, so their lines are left out (counted as `mail_other_line`).
Before a line is sent, and before secret masking (so that no secret rule
can take an address's `@` and leave its local part), every address in it
is changed: the local part is replaced by `h:` and the first 12 hex digits
of its HMAC-SHA256, keyed with the organization's mail key and computed
over the local part lowercased; the domain is kept, lowercased
(`alice@example.org` becomes `h:3f9a1c2e5b7d@example.org`). The local part
is everything before the `@` back to a space, `<`, `,`, `;`, `:` or `"`
(VERP and SRS addresses, `list-bounces+alice=example.com@…`, are hashed
whole), except a known field name (`sasl_username=`, `from=`…); a quoted
local part is hashed with its quotes. Names without a domain are
fingerprinted too: Postfix's `from=<www-data>`, `to=<…>`, `orig_to=<…>`,
`user=<…>`, `sasl_username=`, Exim's authenticated id (`A=plain:…`) and
local deliveries, and local's `unknown user: "…"`. What a remote server
answered (after `said:`, or Exim's `SMTP error from remote mail server`)
is masked after its status codes (`[MASKED:remote_reply]`). The header or
body line Postfix's `header_checks` and `body_checks` log is replaced by
`[MASKED:mail_content]`, keeping only the envelope after the last
`from <client>;` (`from=<…> to=<…> proto=… helo=<…>`), and Exim's subject
(`T="…"` on arrival lines, with `log_selector = +subject`) by
`[MASKED:mail_subject]`. Mail configuration text gets the same address
treatment (`always_bcc`, notice recipients); without a key its local
parts become `[MASKED:mail_address]`. Masking reads each line once, left
to right, so a long line costs no more than its length.

The key (`keys/mail-key.txt` in the tool's directory, made by `checker
init`, or on first use for a directory set up before) travels in the
settings, so it is in the collector's memory on the server for the run; the
manifest shows only an identifier of it. The program, settings included,
reaches the collector on sudo's input, and sudo writes its input to disk
where input logging is on; the collector can't tell before sudo has logged
it. So `sudoers` reports `sudo_input_logging`: `on` (an un-negated
`log_input` or `log_stdin`, a `LOG_INPUT:` tag, or a `sudo.conf` plugin
other than sudoers' own), `off` (every sudoers file read whole, none of
those, and rules only from files in `nsswitch.conf`), or `unknown` (also when `/etc/sudoers` is missing, `sudo.conf` or
`nsswitch.conf` can't be read whole through their links, or a `sudo.conf`
plugin line has arguments, which can point sudo at other rules). Sudo's
lexer is followed: `!!log_input` sets it, blanks may precede a tag's
colon, and `#1000` starts a rule, not a comment. The
controller reads it as the stream arrives and keeps, per host, an HMAC tag
of it, its host's address and a fresh random nonce, keyed with the mail key
(`keys/mail-gate.json`: without the key it shows neither the state nor
whether it changed), and sends the key only to a host whose latest
collection, at the same address, said `off`. Deciding closes the host's
gate until the run's own answer is recorded (after its bundle), so a run
whose answer is lost leaves it closed; a damaged gate file counts as
closed for every host. A host's first collection, a host whose sudo
logs its input, and a host whose last collection couldn't tell (sudo's
own listing failing, where rules come from a directory) get no key: no mail log is sent
(`mail_logs_withheld`, with the controller's reason), and the coverage
says so. A run that leaves out `sudoers` keeps the host's last answer.

An intruder with root on the server during a collection could read the key
from the collector's memory, and then test guesses of addresses against
that organization's fingerprints. Keeping one key per organization limits
that; if a server is known to have been compromised, replacing the key
(and so starting the fingerprints afresh) is a planned follow-up.

## `web_logs`

**Why:** check 8.12 (web applications): web shells and what they start,
exploit attempts that got an answer, error bursts.

**Reads:**
- nginx's, Apache's and PHP-FPM's configuration as masked text:
  `/etc/nginx/nginx.conf`, `conf.d`, `sites-enabled`;
  `/etc/apache2/apache2.conf`, `envvars`, `sites-enabled`, `conf-enabled`;
  `/etc/httpd/conf/httpd.conf`, `conf.d`; `/etc/php-fpm.conf`,
  `/etc/php-fpm.d`, `/etc/php/*/fpm/php-fpm.conf` and `pool.d`, Arch's
  `/etc/php/php-fpm.conf` and `php-fpm.d`, and
  Remi's `/etc/opt/remi/php*/php-fpm.conf` and `php-fpm.d`;
- PHP's own settings, for threat packs' mitigations (decision D4): each
  web-facing PHP's `php.ini` and `conf.d/*.ini` (`/etc/php/*/{fpm,apache2,cgi}`,
  not the CLI's; `/etc/php.ini` and `/etc/php.d`; Arch's `/etc/php/php.ini` and
  `conf.d`, which its CLI shares; Remi's
  `/etc/opt/remi/php*/php.ini` and `php.d`), by file, never by running
  `php`. Only directive and `[section]` lines are sent, masked; comments and
  blank lines are left out. A directive whose value is or may hold a
  secret (`*_pw`, `license`, `secret`, `token`, `auth`, `key`, `dsn`,
  `save_path`, `credential`) has its whole value masked. A `conf.d` link
  into `mods-available` is followed and sent under its target's name,
  with a `config_link` record. The log files php.ini names (PHP's own
  `error_log`) are not read;
- the log files that configuration names (`access_log`, `error_log`,
  `CustomLog`, `TransferLog`, `ErrorLog`, PHP-FPM's `error_log`, `slowlog`
  and `access.log`; `${APACHE_LOG_DIR}` and RHEL's relative `logs/`
  understood; pipes and syslog targets skipped), with their rotated copies,
  and the files in `/var/log/nginx`, `/var/log/apache2`, `/var/log/httpd`
  and `/var/log/php-fpm`, and `/var/log/php*-fpm.log`, told apart by name
  (`access`, or `error`/`slow`). Error logs are always sent; access logs
  only where the organization chose them in `checker init
  --web-access-logs` (policy §7); a file named both ways, or neither, in
  the web log folders counts as an access log. Links in `sites-enabled`
  and `conf-enabled` are followed, as the server follows them. Only files
  last written within the
  window; `web_logs_summary` counts what was found and sent;
- program starts from the audit log (`/var/log/audit/audit.log` and
  `.1`–`.4`, read oldest first, at most 64 MiB): `SYSCALL` records for
  `execve`/`execveat` with their `EXECVE` and `CWD` records, joined by
  serial, for the chosen accounts (`--exec-records`: `web` — `www-data`,
  `apache`, `nginx`, `http`, `wwwrun`, `lighttpd` and the configuration's
  `web_users` — by default; `privileged` adds root, service and
  administrator accounts as `home_text` reads them; `all`), within the
  window, newest 20,000 kept (at most the newest 64 MiB of the logs; a
  command split over several `EXECVE` records joined; records matched by
  time and serial). Each `exec_record` carries the user (`uid`,
  `euid`, `auid`), `pid`, `ppid`, `comm`, `exe`, `cwd` and the arguments
  joined and masked like any command line, control characters included,
  then cut to 4,096 characters (hex and split arguments decoded); `comm`,
  `exe` and `cwd` masked too. With no audit log, `exec_records_unavailable`
  says so; `docs/auditd-web.rules` sets auditd up to record them.

A `web_accounts` record names the accounts that count as the web
server's (the usual ones and `web_users`), for the checks.

**Masking (policy §7):** before secret masking, every query string in a
line (the request's, and a referrer's; escaped characters and fragments
included) keeps its names and has each value replaced by `[MASKED:value]`,
or, where the value (percent-decoded twice) matches an attack, by a marker
naming it: `traversal` (`../`), `php_wrapper` (`php://`, `phar://`,
`data://`…), `php_code` (`<?php`), `jndi` (`${jndi:`…), `shellshock`
(`() { :;};`), `shell` (`;sh`, `|curl`, `$(`…), `nul` (`%00`), `sql`
(`union select`, `sleep(`). A referrer keeps its scheme and host; the rest
becomes `[MASKED:referrer]` (or an attack marker). In an access log, a
combined-format line (with or without Apache's virtual host first) has its
user agent cut to 256 characters (`[cut]`; characters, never splitting
one), and anything a custom format adds after it is masked field by field;
a line in no known format (custom, JSON) is masked the same way throughout:
every quoted URL cut to its scheme and host, every `name=value`'s value
masked (cookies, form fields), every quoted field over 256 characters cut.
Error logs get the query, referrer (quoted or not) and quoted-URL masking.
Visitors' addresses are kept. Logs are read newest first; program starts
are read before the logs, so long logs can't crowd them out, and the
summary is written however the module ends. Each pattern reads a line
once, left to right.

## `containers`

**Why:** check 8.13 (containers): containers that hold the host, new
containers and images.

**Reads** (decision 4: the runtimes' state files only, never their sockets;
Podman's is usually socket-activated, so connecting would start
`podman.service`):
- Docker: its data roots (`data-root`, or the old `graph`, from
  `/etc/docker/daemon.json`; else `/var/lib/docker` and the snap's
  `/var/snap/docker/common/var-lib-docker`) and their userns-remap
  subdirectories (`<uid>.<gid>`): each container's `config.v2.json` and
  `hostconfig.json` (at most 4 MiB each, 2,000 containers);
- Podman (root): its storage root and driver (`graphroot` and `driver`
  from `storage.conf`'s `[storage]` table; else `/var/lib/containers/storage`):
  `<driver>-containers/containers.json` (any driver: overlay, vfs, btrfs,
  zfs), and each container's OCI `userdata/config.json`. Buildah's working
  containers are skipped; a container created but never started (no
  runtime spec yet) is counted, not read.

**Sends** a `container` record per container with only: runtime, id, name,
image, created; Docker's running flag; privileged (Docker's flag; Podman's
`io.podman.annotations.privileged`, or every capability), capabilities
(Docker's added ones; Podman's bounding set, which a set-user-ID program
regains even when the container runs as a user), canonical (`SYS_ADMIN`);
whether it shares the host's PID, network and IPC namespaces (booleans:
never network names); devices; security options; and mounts: type, host
source (bind mounts only: a volume or tmpfs has none; Podman's own mounts
from its storage are left out), destination, read-write. Names, images and
paths are masked like any text a user chose. Never the environment (it
holds secrets), labels, process IDs, or any file's text. A file that can't
be read or parsed, including a missing `hostconfig.json` (then nothing is
said of its privileges, rather than "none"), is a `containers_unreadable`
record; `containers_summary` counts what was inventoried and created but
not started, and names what is present but not read: Kubernetes
(`kubelet`), k3s, MicroK8s, containerd namespaces other than Docker's own
`moby`, LXD, LXC, and rootless Podman or Docker in home directories.

## Protected files

Some files are collected only as structured records, status or metadata,
never as text: `/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/gshadow` and
their `-` backups, `/etc/security/opasswd` (old password hashes), and every
account's shell history. These rules keep their contents in, checked on the
file actually opened, after any links:

- **Configuration and log text is read only from system locations** —
  `/etc`, `/usr`, `/lib`, `/lib64`, `/var/log`, `/run`. Cron's and `at`'s
  spools (`/var/spool/cron`, `/var/spool/at`) are read only by `cron`'s own
  walk of them, which tells crontabs, `at` jobs and job output apart; no
  configuration link can reach them. A link that leads
  anywhere else, a home directory included, is not followed for its text.
  History files live in home directories, so no configuration link can
  carry one out, whether or not the home search found it.
- **Nothing hard-linked is read as text**, since a hard link could be any
  file — except root-owned distribution content under `/usr` that a
  program's own configuration names, where packages ship hard links (RHEL's
  crypto policies, for example). Files found by walking a directory (the
  persistence modules) get no exception: ownership can't vouch for them,
  since root's shell can write a history file into a user's home (`su`
  without `-` keeps `HOME`).
- **Nothing protected is hashed either**: a short file's hash can be
  guessed, so directory walks and home start-up files skip the hash of any
  file these rules refuse.
- **The account files above, and the history files in every `/etc/passwd`
  account's home, are refused by device and inode**, however they're
  reached and whatever the name; anything named like a history file is
  refused too.
- **Nothing inside an account's home is read as configuration** where shell
  history can exist there — the account has a login shell, or a history
  file is already present — even where the home lies inside a system
  location. Service accounts' runtime homes without either (Ubuntu 22.04's
  `systemd-network` at `/run/systemd`, `sshd` at `/run/sshd`) stay
  readable, since `/run/systemd/system` is itself evidence. A custom-named
  history file in a no-login account's home, with no default history beside
  it, is not recognised.

Key files, whose place is the home directory, are read wherever sshd reads
them, but never if hard-linked or named like a history file — and only
public keys' fingerprints, options and comments are taken from them. A file
refused by any rule is described (`unreadable_file`, with the reason)
instead. An include pointing outside the system locations (for example
`/opt/app/sudoers`) is therefore recorded but not sent.

## Network drives and automounted folders

On a server joined to a domain, home folders are often network drives that
the automounter connects the first time anything looks inside them. That
would be a change to the server, and a lookup on a slow or unreachable file
server can block in the kernel, past any time limit. So before looking
inside any path — a home, a configuration link's target, a key file — the
collector checks the mount table (its own `/proc/<pid>/mountinfo`, kernel memory).
Anything under an `autofs` mount point (except listing an indirect map's
directory itself, which mounts nothing; a direct map's mount point is never
touched, since any access mounts it) or on a network file system (NFS, CIFS/SMB,
Ceph, GlusterFS, Lustre, GPFS, AFS, 9p, sshfs, WebDAV and similar) is left
alone and recorded as `not_examined` with the reason (`automount` or
`network_filesystem`). The check sits where every file-system access goes —
the function that turns a path on the server into one the operating system
opens — so no lookup can bypass it: parent directories are resolved one step
at a time, checking the mount table before each, and a final symbolic link's
destination is checked too, so a link can't lead the collector onto such a
mount either; glob patterns are expanded one directory
at a time behind the same check, and stop at 10,000 entries or the module's
time limit — returning no matches at all rather than partial ones (recorded
as `not_examined` with reason `limit`). Directory listings (`sudoers.d`,
`/etc/pam.d`) are read incrementally and stop at 1024 entries, saying so. Directory walks
check each entry the same way before reading its metadata. On a server with no automounted or network
mounts at all, the check costs nothing.

Directives (includes, `AuthorizedKeysFile`) are looked for in the first
1 MiB of each sudo and sshd configuration file; a longer file gets a
`directives_incomplete` record, since what lies beyond could change what is
collected.

## Configuration files that are links

`sudoers`, `ssh` and `pam` read configuration the way sudo, sshd and PAM
do: through symbolic links, which RHEL's `authselect` and crypto policies
use by design (`/etc/pam.d/system-auth` → `/etc/authselect/system-auth`). A
`config_link` record gives the link, its target and the resolved path; the
resolved file is then sent, still only if it is a regular file. Key files
follow links too (see `ssh`); logs never do.

## Commands

Where a file can't practically be read directly, a module runs a command
from the collector's fixed allow-list (DESIGN.md §5.4). The settings can't
add to the list or change a command's arguments. Today the list is
`journalctl`, `nft`, `iptables-legacy-save`, `ip6tables-legacy-save`,
`sudo` (only `sudo -n -ll -U <account>`, see `sudoers`) and `systemctl`
(only `systemctl show --property=UnitPath`, see "Units of signed-in
accounts, and named folders"); the manifest carries the list as
`commands_allowed`.

A command runs only from its absolute path (`/usr/bin/…` or `/bin/…`, never
a search of `PATH`), and only if that file is owned by root and writable by
no one else; otherwise a `command_unavailable` record says why. It gets no
input (`/dev/null`), a fixed environment (`PATH` and `LC_ALL=C.UTF-8`
only), `/` as its working directory, and the collector's lowered priority.
It runs in its own process group, which is killed when the module's time
runs out or its output reaches the size cap (the source says which), and
again when the command ends, so nothing it started outlives it. Its output is masked line by line exactly
like a file. The source records the command line, the executable's owner,
mode, times and SHA-256, the exit status, and the first 4 KiB of its error
output, masked; if that output was longer, or the command was stopped
part-way through a line, that unfinished line is left out
(`stderr_truncated`). A command that fails on its own (non-zero exit
status) ends its module with status `error`.

`sudo`'s listing is the one exception to sending: the collector reads it
for input logging and sends only its verdict. It runs the same way (from
its absolute path, no input, the fixed environment), stopped after 20
seconds.

## Directory walks

Modules that list directories (from Phase 1's accounts, persistence and
file-system modules on) share one bounded walk. It never follows a symbolic
link (it records the link's target instead), never descends into another
file system (but for `/boot/efi`, see `system_files`), and opens directories
without updating their access times.
Each directory it opens must still be the one it listed (same device and
inode); one replaced meanwhile — say a parent swapped for a link — is
recorded as replaced, not followed. A top path that is itself a link is
recorded with its target and not followed.
For each entry it sends the path, type, mode (including set-user-ID and
set-group-ID bits), owner, group, size, link count, inode and change and
modification times; regular files under a size limit — executables, or
every file where the module says so — also get a SHA-256. Each walk has a
depth limit, an entry limit and the module's time limit, and its summary
says whether any of them cut it short, so a gap is never read as "nothing
there".
