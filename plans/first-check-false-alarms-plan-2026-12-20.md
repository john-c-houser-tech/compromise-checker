# Plan: false alarms on a first check (2026-12-20)

## What happened

John's beginner test of 0.3.2 set up a long-running production web server through the new
guided setup, then ran its first check. It came back **Critical, 92%**. Every finding behind
the score was then traced, on the server itself, to the person setting it up, the setup, or
PHP's normal behaviour: there was no sign of a break-in. A beginner shown that number would
either panic or stop trusting the tool, so the first check has to be right on a server like
this one: Ubuntu, PHP-FPM 8.4 with opcache, two PHP applications installed with Composer, a
controller behind a home router.

From the default 2% prior, these are what added up (each finding's weight, after the caps
in `docs/scoring.md`):

| Weight | Finding | What it was |
|---|---|---|
| ×5 | A process has code mapped from shared memory (PHP-FPM's master and workers) | PHP's opcache JIT buffer. `opcache.jit=off` (not `disable`) still makes it, so it can be turned on as PHP runs |
| ×4 | An account or group was changed: created `compromise-checker` | the setup commands, minutes before the check |
| ×1.5 | An account or group was changed: deleted `scanner` | an earlier setup attempt, taken away by hand |
| ×1.5 | sudo failed (wrong password) | the administrator's own typing, each within a minute of their own login |
| ×1.5 | Programs or scripts whose modification time is long before their change time | Composer's `vendor/*/*/bin` scripts, unpacked with their packages' own dates |
| ×1.5 each | Logins at unusual hours; an interface that sent far more than it received; and the rest | real, weak signals: left as they are |

The coverage also said: "this tool's own SSH login was not recognised (NAT?)". So the tool's
own login, and what followed from it, were judged like anyone else's.

## What's already there

- `checker/profiles/base.yaml` has `base-php-fpm-opcache`, which explains exactly the first
  row, and `docs/whitelists.md` says `base` is "for every host". But a profile only applies
  when a whitelist file names it, and nothing does that for you: a server added in the web
  interface never gets it.
- `events.mark_own_session` recognises the tool's own login by its source port (and address,
  when the controller's is public). Behind a router the port the server sees isn't the one
  the controller used, so nothing matches.
- `checks/accounts.py` already lowers an account a package install made (`_package_account`).
  It doesn't know the account the tool itself signs in as.
- `files.backdated` is low and grouped by folder, and its docstring already says files
  unpacked from an archive keep their old times.

## Decisions (John's to make, one at a time)

1. **PHP's JIT buffer is recognised by the check, from the server's own PHP settings.**
   **Decided: yes, as recommended (John, 2026-12-20).**
   `base-php-fpm-opcache` can't simply be turned on for everyone: its own reason says code a
   script maps through PHP's FFI looks the same, so on every PHP server that attack would stop
   showing (a side-agent note, 2026-12-20). Recommended instead: `process.injected` itself
   drops the shared-memory kind to info, saying it's PHP's JIT buffer, only when all of these
   hold:
   - the process is the system's PHP-FPM (`/usr/sbin/php-fpm*`), and the mapping is shared
     memory, nothing else;
   - the server's php.ini files, as collected, make the buffer: opcache on, `opcache.jit` not
     `disable` (`0` is off, which keeps the buffer), and `opcache.jit_buffer_size` above 0, defaults included, as the
     threat packs' mitigations already work out;
   - FFI isn't open to scripts: `ffi.enable` isn't `true` (its default, `preload`, lets only
     the administrator's preloaded code use it).

   Settings that can't be read, or `ffi.enable=true`, leave the finding as it is. The PHP rule
   comes out of the `base` profile, so turning `base` on can't reopen the gap.
1b. **The rest of `base` applies to every host unless turned off.**
   **Decided: yes, as recommended (John, 2026-12-20).** Recommended: once its PHP
   rule is gone, `base` (firewalld's libffi closures, AlmaLinux 10's `/boot/efi` modes) becomes
   the widest layer, with `base_profile: false` in `config.yaml` to turn it off (in the
   configuration's history, as other settings are). This doesn't change this server's score,
   but RHEL-family servers get the same first-check trouble without it.
2. **The tool's own login is also recognised by the key, when the port can't be.**
   **Decided: yes, as recommended (John, 2026-12-20).** Recommended:
   when no login matches by port, take the one accepted login for the session's account, with
   the exact key this machine used (sshd logs its fingerprint), inside the session's own time
   window, and only if there's exactly one such login. Two or more, or none, and nothing is
   marked, as now. Only this machine holds that key. Someone with root on the server can write
   any log line they like anyway (#188), so this gives an attacker nothing they didn't have.
3. **The account the tool signs in as, made before its first collection, is the setup's.**
   **Decided: yes, as recommended (John, 2026-12-20).**
   Recommended: an `account.created` (and its own `group.created`) for the server's account,
   logged before the tool's first login to it, drops to info with "made for this tool". Its
   deletion of an earlier attempt stays low: the tool can't tell that from someone else's
   account being removed.
4. **Scripts in a Composer tree are unpacked, not backdated.**
   **Decided: yes, as recommended (John, 2026-12-20).** Recommended: in `files.backdated`,
   a program or script under `…/vendor/<vendor>/<package>/` in an application that also has
   `vendor/autoload.php` drops to info, saying Composer unpacks packages with their own dates.
   Anything else in the same folder still counts, and a script changed in `vendor/` after the
   baseline is still `files.web`'s finding, as now.
5. **Measure before touching the score itself.**
   **Decided: yes, as recommended (John, 2026-12-20).** Recommended: no change to the scoring model
   in this plan. Once 1 to 4 are in, the same collection is analysed again, and a golden
   case shaped like this server (built from scratch, with none of its names or addresses) has
   to come out Low. Only if it doesn't is a change to the model planned, separately.

## Steps (one pull request each, after the decisions)

1. **PHP's JIT buffer** (decision 1): `process.injected` reads the collected php.ini settings.
   Tests: the buffer made and FFI closed (info); `opcache.jit=disable`; a zero buffer size;
   `ffi.enable=true`; settings unreadable; another program with the same mapping (each still
   medium). The rule leaves `base.yaml`, and `docs/whitelists.md` and `docs/checks.md` say why.
1b. **`base` on by default** (decision 1b), with the configuration setting, the docs saying
   so, and a test that a server with no whitelist file gets it.
2. **Own login by key behind a router** (decision 2): `mark_own_session`'s fallback, and the
   coverage gap only when neither way found it. Tests: one matching login, two, none, a
   different key.
3. **The setup's own account** (decision 3): `checks/accounts.py`, with tests for the account
   made before the first login, one made after it (still medium), and another account (still
   medium).
4. **Composer trees** (decision 4): `files.backdated`, with tests for a Composer tree, the same
   path without `vendor/autoload.php`, and a backdated file beside them that isn't Composer's.
5. **The measurement** (decision 5): the golden case, and John runs `checker analyze` once more
   on the real collection. The result goes in this plan's as-built notes, with no server
   details.

Each goes through the agent review, then John's alternate-model review, and merges into dev.
A release with all five follows, so the server can be checked again from the web interface.

## Not in this plan

- An innocuous name for the setup's account (`ROADMAP.md`, #461).
- The weak signals left as they are: logins at unusual hours, an interface that sent far more
  than it received. Each counted ×1.5, and each was real.

## As built

- **Step 1** (`fix/php-jit-buffer`): `mitigation.fpm_jit_buffer` reads the process's own set-up
  (Debian's by the version in `php-fpm8.4`; RHEL's `/usr/sbin/php-fpm` and Arch's
  `/usr/bin/php-fpm`, which name none, only with every setting set) with the pack mitigations'
  chain. Opcache has to be loaded (`zend_extension`, or PHP 8.5 and later) and on; defaults
  follow the version (8.4: `disable` and 64M; 8.0 to 8.3: `tracing` and 0). FFI is judged
  host-wide with the mitigations' places, so a pool's `php_admin_value` or a site's
  `PHP_ADMIN_VALUE` counts. A PHP built without the JIT would be let through too.
  After the agent review: only the system's PHP-FPM (a root master, child of init, its title
  naming the set-up's configuration, and its workers), since anyone can run php-fpm with FFI on
  from its command line; only `/dev/zero`, not System V memory; `opcache.preload` empty; known
  `opcache.jit` values only; x86-64 and arm64 only. Not taken: that an empty `opcache.jit`
  means `disable` (the ini scanner turns a bare `off` into it, and the JIT reads it as off).
  Merged as #463, with `CHECKS_VERSION` 47.
- **Step 1b** (`feat/base-profile-default`): `whitelist.defaults(home)` is the widest layer
  ("defaults") of every set `load`, `load_with` and `other_sets` build, unless `config.yaml` has
  `base_profile: false` (settable, so in the configuration's history). `whitelist stale` leaves
  the base rules out. Every host's whitelist hash changes, so stored analyses are redone.
  After the agent review: the web interface's proposal preview builds its set with the
  defaults too; a `disable` of a base rule while base is off is kept, not an error; an
  unreadable `config.yaml` is a whitelist error; `stale` opens no analysis for a host with
  only base rules.
- **Step 2** (`fix/own-login-by-key`): `mark_own_session` takes the port-matched logins as
  before; with no accepted login among them, the one accepted login with exactly the session's
  key (and the public address, when there is one) in the window. Failed logins aren't taken by
  key. `PARSER_VERSION` 15, so stored analyses are redone.
  After the agent review: only with no port match at all (a failed login on the port means
  the router didn't change it), only for `auth: key` (an agent's key is the administrator's
  own; the session now records `auth`), only between the session's start and its first data
  (30 s either side, not the 5-minute window), only sshd's own journal lines, one sshd process
  however many sources log it, and not when an auth source was cut short (the newest lines go
  first). Sessions stored before this have no `auth`, so they get no fallback.
- **Step 3** (`fix/setup-account`): `accounts._made_for_this_tool`: `account.created` (or
  `group.created`) naming `context.scanner`, at the host's first collection (no
  `previous_time`), logged at or before `collected_at`. Later collections already treat it as
  "before the baseline" when the baseline logged it. `CHECKS_VERSION` 48.
  After the agent review: only when the session records the host's account setting as "new"
  (an existing account or root was there before the tool); only the last creation of the name,
  within a day before the check, not deleted or renamed since, with the account's UID now and
  a primary group that isn't root-equivalent; its group only within 10 s of it and with its GID.
  Sessions stored before this have no account setting, so they get nothing lowered.
- **Step 4** (`fix/composer-vendor-times`): `files._in_composer_package`, in `web_files` only:
  the first `/vendor/` in the path, then a vendor and a package folder, and the application's
  `vendor/autoload.php` listed as a regular file. Its own info finding per folder, apart from
  the low one for anything else there. `CHECKS_VERSION` 49.
  After the agent review: scripts only (not programs); no upload, scratch or hidden folder
  before `vendor/`; and a change time no later than 60 s after `autoload.php`'s, which Composer
  rewrites after the packages at every install, so a script dropped and timestomped there since
  stays low. To check in step 5: a deploy that copies `vendor/` whole could write
  `autoload.php` before the packages by more than the slack. Step 5's case doesn't test that
  order; it moved to John's run of `checker analyze` on the real collection, whose Composer
  scripts show which way that server's deploys write them.
  **Answered by the real server's check on 0.3.3 (2026-12-20):** the premise was wrong.
  Composer rewrites `autoload.php` only when its content changes, so after a package update it
  is older than the packages, and two Composer folders stayed low. Composer's record of its
  packages, `vendor/composer/installed.php`, is written after them at every install or update
  that changes one: on the server only Composer's own autoload maps were newer, by seconds.
  So a script is now timed against the newer of the two (John, 2026-12-20). `CHECKS_VERSION`
  51. Still unmeasured: a deploy that copies `vendor/` whole, where both files can land
  before the packages by more than the slack.
- **Step 5, the golden case** (`test/first-check-measurement`): `tests/test_first_check_shape.py`
  builds the case from the fresh Ubuntu 24.04 golden case (a throwaway server's real first
  collection). It adds PHP-FPM 8.4 with its JIT buffer, two Composer applications, the setup's
  account at the first check, an earlier attempt's removal, and an operator's month of logins,
  two of them at odd hours, with two mistyped sudo passwords. eth0 is as busy as a web server's.
  The tool's login comes through a router, and its key finds the same events its port did,
  among all the logins added. The accounts and groups the proof's package installs made a minute
  before collecting are taken out: a long-running server made its own long before the logs it
  keeps. The proofs' whitelist stays, apart from its rule for the scanner account.
  `golden.run_case` takes the case's `scanner` and `scanner_new`; only this case names them.
  **Result: not Low, narrowly.** Every false alarm of steps 1–4 is information. From the 2% prior
  alone, the case is 9.4%, just under Low's 10%. The packs' exposure raises that prior: three
  short, patched windows (ratios 3, 2 and 5 by window shares of 11%, 2% and 6%, as the server's
  report gave them) add 0.23 in log-odds, to 2.5%, and the case is then **11.5%, Elevated**.
  The four low findings left come from four checks: the earlier attempt's removal, the mistyped
  sudo passwords, the odd-hour logins, and eth0's traffic. Each is ordinary, and together they
  add up. So, as decided, a change to the scoring model is planned separately
  (`plans/first-check-scoring-plan-2026-12-20.md`); the Low test, with the exposure, is marked as
  an expected failure until it lands.
  The agent review found the first version's 17% was mostly the proof's own package installs,
  and that it had left the exposure out. Both were fixed as above.
  `checker analyze` on the real collection is still John's to run. Its stored session has no
  `auth` or `account`, so it shows steps 1 and 4 only; steps 2 and 3 need a fresh check after the
  release.
