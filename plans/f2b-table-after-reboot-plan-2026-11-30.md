# fail2ban's table missing after a reboot (2026-11-30)

Advisory GHSA-wvwj-88xw-vgqw, worked on in its temporary private fork. This file becomes public
with the fix, so what is still unfixed (the fix's known limits, and anything found on the way)
is kept in the private advisories, not here (AGENTS.md: weaknesses stay private until fixed).
Draft 2. John settled all eight decisions on 2026-11-30.

## The problem

With fail2ban's nftables ban action, fail2ban's table (`inet f2b-table`, holding `f2b-chain` and
the jails' `addr-set-*`) seems to exist only after fail2ban's first ban. After a reboot, until the
first ban, the table is absent. If the baseline was taken while the table existed, `net.config`
(`variant=firewall`) reports "Firewall rules removed since the baseline" (medium) for the table,
its chain and its set. The snapshot only ever shows these as "managed by other software: rules
not compared", so the finding is about the table's absence, not about rules.

Seen with 0.1.8 on Ubuntu 24.04. The baseline was accepted with the table present, the operator
rebooted, and the next collection ran 61 seconds after fail2ban-server started. That one
finding moved a clean host from Elevated to High.

## Why a narrow fix is needed

Not counting the table's absence while fail2ban-server runs would be a way to hide: an intruder
with root deletes the table, unbanning everyone including themselves, and the checker says
nothing. Restarting fail2ban is just as quiet. So only a reboot explains an absence (decision 1),
and only when fail2ban's own log shows nothing was banned after it came back (decision 4).

## The rule

A firewall line removed since the baseline, belonging to a table named `f2b-*` (the table, its
managed chain, its sets), is **explained by a reboot** when all of these hold:

1. **A boot since the table was last seen.** The host's current boot started after the
   collection of the latest snapshot, baseline or previous, in which the table was present.
2. **fail2ban came back.** fail2ban-server is running.
3. **No ban since the boot.** fail2ban's log is read and covers the time from the boot to the
   collection. In that time it shows no `Ban` or `Restore Ban` in any jail, no stop, and one
   start only: the running server's own. (Draft 1 said "from that process's start", which let a
   restart since the boot explain the absence, against decision 1. Both reviews found it;
   corrected 2026-11-30.)

An explained removal becomes an **informational** finding (decision 2) that names the boot.
Every other removal stays the medium it is today. That includes fail2ban not running
(decision 3), a log that is missing, unreadable, or doesn't reach back to the start, and any
other log target. Only the `f2b-` table's own lines are affected. Removals in other tables and
other managed prefixes are left alone.

## Steps (one pull request, in the fork, into `dev`)

### F.1 Collector: fail2ban's log

- A module that reads `/var/log/fail2ban.log` and its rotated copies (`.1`, `.N.gz`, dateext),
  in the same way `package_history` reads dpkg's log: parsed on the server, regular files only,
  within the look-back window, the newest kept when there are too many.
- Only lines from `fail2ban.server` (start and stop) and `fail2ban.actions` (`Ban`,
  `Restore Ban`, `Unban`) are kept. Each sends its time (as written, local time), the action and
  the jail. **No addresses** (decision 5): the check needs only whether a ban happened.
- The span the log covers is recorded, so "doesn't reach back to the start" can be told apart
  from "no bans". When no log is found, that is recorded too.
- Python 3.9, standard library only, writes nothing. Described in `docs/collector-modules.md`
  and §7 of the security and privacy policy.

### F.2 Events

fail2ban's records become events (`fail2ban.start`, `fail2ban.stop`, `fail2ban.ban`,
`fail2ban.unban`), in the host's zone like dpkg's lines. `PARSER_VERSION` is bumped.

### F.3 The check

The rule above, in `net.config`'s firewall part (`checker/checks/network.py`). Removed keys from
an `f2b-` table that the rule explains are split off into one informational finding (a new
variant, `f2b_after_reboot`) naming the boot and fail2ban's start. The rest go into the medium
finding as today. `CHECKS_VERSION` is bumped. The variant is registered, listed in
`docs/checks.md` with its band, given words in `checker/web/finding_words.py`, and explained in
`docs/scoring.md`.

### F.4 Tests

- Collector: log parsing (formats from Ubuntu 22.04/24.04/26.04 and Rocky 9/10, rotated and
  compressed copies, other loggers' lines ignored, no address in what is sent, no log, a huge
  log).
- Check: reboot then no ban (informational); reboot then a ban, then the table deleted
  (medium); the table deleted in the same boot (medium); fail2ban restarted without a reboot
  (medium); fail2ban not running (medium); the log missing, or not reaching back (medium); the
  table present in the baseline, absent in the previous snapshot and absent now, in the same
  boot (informational, as long as there has been no ban).
- Golden reports: `scripts/update_golden.py`, and only the expected moves.

### F.5 Before merging (no CI in the fork)

GitHub doesn't run Actions in an advisory's temporary private fork, so before merging:

- the full bar on the laptop: `ruff check . && ruff format --check . && pytest -n auto`;
- the collector tests under each target's own python3, in Docker, using CI's images
  (rockylinux 9 and 10, ubuntu 22.04, 24.04 and 26.04):
  `python3 -m unittest discover -s tests/collector`;
- two independent reviews, and a re-review after substantial fixes (AGENTS.md);
- CI runs on `dev` straight after the merge, before any release.

The readonly proof and a reboot proof on a throwaway Linode cost money: run only with John's
approval.

### F.6 Ship and disclose

Once merged, the commits are public, so the release follows promptly (John's). After that the
advisory is published with the release noted as the fix. The CHANGELOG entry is written at
release time.

## Decisions

1. **What explains the absence:** a reboot only, not a restart of fail2ban (John, 2026-11-30).
2. **Band when explained:** informational (John, 2026-11-30).
3. **fail2ban not running:** medium, as today (John, 2026-11-30).
4. **Proof of no bans:** collect fail2ban's log. Explained only when it shows no ban since
   the boot; otherwise medium (John, 2026-11-30; "since the boot" as rule 3 corrected).
5. **No banned addresses sent:** only the time, jail and action of each line (John, 2026-11-30).
6. **Known limits the reviews raised** stay out of this fix (John, 2026-11-30). Like every
   unfixed limit, they are described in the private advisory, not in this file (AGENTS.md).
7. **The live log must carry on from the previous collection's** (the same file no smaller, or
   renamed by one rotation, no smaller), accepting that a host not collected between rotations
   keeps the medium after a reboot (John, 2026-11-30).
8. **fail2ban's database as a second witness, in this fix:** the collector reads the time of the
   newest ban in fail2ban's own database, and the check requires no ban there from the boot on
   (John, 2026-11-30). No database, or one that can't be read or has changes waiting beside
   it, keeps the medium: the cautious reading of decision 4 (John confirmed, 2026-11-30).

## As built (F.1–F.4, 2026-11-30, with the reviews' fixes)

- **Collector** (`fail2ban_history`, in the `network` module, in its own share of the module's
  time): as F.1. fail2ban writes local time and is a Python program reading the server's zone,
  so the collector converts each time to UTC itself, and sends the local text too. An hour that
  happens twice is read as the later reading, every time (both readings are tried, so nothing
  depends on what was read before), and flagged `time_uncertain`. A later reading only ever
  makes the check more cautious. Any jail's ban counts, whatever its name; only a plain name is
  sent; a ban line whose jail even that can't read (a `]` in its name) still counts, with no
  jail. fail2ban's process id is sent with each line. `complete_from` is the latest of the
  oldest line read, the window's start (look-back plus a day), and the oldest entry kept when
  more than 20,000 were found. Up to 256 MB of each file is read, and 512 MB in all. A line
  longer than 4 KB is skipped whole, so a piece of one can't pass for a line. `cut` is set by an
  `.xz` or `.bz2` copy this Python can't open, a read error, a cap reached, running out of time,
  or a numbered copy missing from between others (`missing`).
- **Collector, database** (`fail2ban_database`, decision 8): `/var/lib/fail2ban/fail2ban.sqlite3`
  opened by `sqlite_readonly`, as rpm's and dnf's are; only `MAX(timeofban)` from `bans` and,
  where it exists (0.11 and later), `bips`, both checked to be tables. A non-number there, an
  error, or no `bans` table means not read. A non-empty `-wal` or `-journal` beside it is
  `pending`. A link isn't followed.
- **Snapshot** (`SNAPSHOT_VERSION` 25): live `boot` (`/proc/stat`'s boot time and boot id, from
  host facts' `uptime`, which the snapshot didn't keep before), live `fail2ban_log` and live
  `fail2ban_db`. Either that isn't as the collector sends it reads as cut, or as not read.
- **Events** (`PARSER_VERSION` 12): `fail2ban.start|stop|ban|restore_ban|unban`, with the jail,
  the process id and `time_uncertain`. An action the parser doesn't know becomes
  `fail2ban.unknown`, which the check reads as a ban. A time without a zone is dropped, and an
  event without a time counts as having happened since the boot.
- **Check** (`CHECKS_VERSION` 33): `net.config`'s `f2b_after_reboot` (informational). It requires:
  - **only the table's own lines gone:** the table, and its chains and sets that the snapshot
    summarises. Any other line of an `f2b-` table (a rule of its own) keeps the finding medium.
    The table must be gone whole;
  - **a boot after every collection that saw the table**, by more than 5 seconds, and a
    different boot id where both snapshots have one;
  - **exactly one fail2ban-server**, not hidden, run by the system's Python
    (`/usr/bin/python3*`, or `/usr/local/bin/python3*`) from its packaged script
    (`/usr/bin/fail2ban-server`, or `/usr/local/bin/` for pip), with only value-less Python
    options before it (`-s`, as a shebang gives). A process names itself, so
    `python3 /tmp/fail2ban-server`, `python3 -X … /usr/bin/fail2ban-server …`, or a copy of
    Python elsewhere doesn't count;
  - **the live log among the files read**, nothing cut, complete from before the boot, and
    carrying on from the previous collection's (decision 7), by the `/var/log` listing both
    snapshots already hold: the same inode no smaller, or that inode now an uncompressed
    rotated copy (`.1`, or a dateext name), no smaller;
  - **fail2ban's database** read, nothing pending beside it, and its newest ban from before
    the boot (or none);
  - **since the boot:** no ban, restored ban or unknown action, and exactly one start, whose
    process id is the running server's and whose time is within two minutes of its process
    starting; and no stop after that start. (The shutdown before the boot logs its own stop
    seconds before the boot, which the slack would otherwise count: a re-review found
    it.)

  All times compared are the host's own clock (the process's start, the boot, the log's times,
  the earlier collections' `host_time`), with 5 seconds' slack in the cautious direction. A time
  that isn't a string with a zone can't be compared and leaves the finding medium; it never
  fails the check.
- **Docs:** `docs/checks.md`, `docs/collector-modules.md`, `docs/events.md`,
  `docs/snapshots.md`, §7 of the security and privacy policy, `docs/scoring.md` (Tuning), and
  the plain words in `checker/web/finding_words.py` (wording John confirmed, 2026-11-30). The
  read-only proof now expects `fail2ban_log` and `fail2ban_db`.
- **Golden reports:** unchanged (none of the cases has fail2ban's table).
- **Reviews:** two independent reviews (an adversarial one, and one against AGENTS.md's rules).
  Both found the restart hole (rule 3 above). The rest of what they found is fixed as listed
  here, and both re-reviewed the fixes; their few further points are fixed too (the system's
  Python, the shutdown's stop, any ban line whatever its jail, §7's wording). Decisions 7 and 8
  were each reviewed by both again: for the log carrying on, a rotated copy counts only as `.1`
  or a dateext name; for the database, no `sqlite3` in the server's Python, or the path changing
  under the read, leaves it not read and the module goes on. What this fix can't see is
  described in the private advisory (decision 6).

- **Follow-up (#296, 2026-11-30):** the collector also reads dateext copies named with dashes
  (`fail2ban.log-2026-11-30`), as the check's `_F2B_RENAMED` already accepted; without them a
  reboot after such a rotation stayed medium. Raised in Copilot's review of #295.

- **Follow-up (2026-11-30):** copies numbered above 1,000 (a `.%Y%m%d` dateformat gives
  `fail2ban.log.20261130`) are read but not counted among the numbered copies, so a gap is only
  looked for among logrotate's own numbers (1,000: John, 2026-11-30). Found in review.

## Not in this plan

- Other managed prefixes (Docker, Kubernetes, CNI, Tailscale) and their tables.
- fail2ban logging to the journal or syslog (`logtarget`): stays medium until asked for.
- Hosts that use iptables rather than nftables for fail2ban.
