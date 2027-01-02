# Security and Privacy Policy

**Compromise Checker**, published by NouriLoop LLC.
Last updated 2026-12-26.

---

## 1. Who this is for

This policy is for the people who decide whether the tool may be used in an
organization: system administrators, security teams, privacy officers and
legal reviewers.

Compromise Checker is software you run yourself. It logs into Linux servers
you name, collects evidence of possible compromise without changing anything,
and analyses that evidence on a machine you control. **NouriLoop LLC does not
run a service, does not receive your data, and cannot see anything the tool
collects.**

## 2. The short version

- The tool only reads. It never changes, deletes or installs anything on the
  servers it checks, and it writes nothing to their disks.
- It leaves the ordinary traces any administrator's login leaves (login and
  sudo records), and it never hides or removes them.
- Evidence is encrypted with a key your organization holds, kept 90 days by
  default, and can be deleted at any time.
- Likely secrets are masked before evidence leaves a server.
- Nothing about your servers or evidence leaves your organization unless you
  turn on the optional AI advisor, and then only what section 9 describes,
  sent with your own account to the AI provider you choose, or you keep the
  tool's index on a database server outside it (section 10).
- By default the tool's machine downloads public files: the list of this
  tool's releases, and the distribution's own packages for the PAM modules on
  your servers, and for configuration, start-up and repository files that were
  added or changed, to check them. Those requests name a public file and its
  version, and carry no server's name, finding or evidence; each can be turned
  off (section 10).
- No telemetry. The tool never contacts NouriLoop LLC.

## 3. Authorization and accountability

- Use the tool only on systems you are authorized to assess.
- The tool checks only the servers listed in its inventory. It has no mode
  that searches networks for servers.
- Every run is recorded with the operator, the machine it ran from, the time,
  and the servers checked.

## 4. What the tool does on a server

- It opens an SSH session and runs the server's own Python interpreter. The
  collector program is sent over the session's input and its results return
  over the session's output. **No file is created on the server.**
- The collector reads log files, system configuration, package records and
  the kernel's process information under `/proc`. Where a file cannot
  practically be read directly, it runs a command from a short published
  list of read-only commands (for example `journalctl` for the systemd
  journal, and the package manager's verify command). Each command used is
  recorded with the evidence.
- It never writes, renames, deletes or changes the permissions of anything.
- It runs at the lowest CPU and disk priority, with a time limit and size
  limits, so that it does not disturb the server's normal work.
- Before each check, unless it is turned off for that server, the tool
  tries every TCP port of the server from the machine it runs on. It does so
  at the address it logs in to and the server's other public addresses that
  it can reach. Each try opens a connection and closes it at once, sending
  nothing. After the check, it tries the ports that answered once more. This
  is how it finds a listening port the server hides from its own records. A
  scan like this can set off an intrusion detection system between that
  machine and the server.
- The collector is a single, human-readable file published with the
  software. A fingerprint (SHA-256 hash) of the exact collector that ran is
  stored with every collection, so you can always check what ran.

## 5. Traces the tool leaves, and why it never removes them

Any login leaves records. The tool's runs leave these:

- the SSH login, in the server's authentication log and login records
  (`wtmp`, `lastlog` or `wtmpdb`);
- the `sudo` entry in the authentication log, plus sudo's own short-lived
  timestamp record (held in memory under `/run`) and, the first time an
  account uses sudo, sudo's one-time notice marker;
- records of the commands run, if the server's audit system is configured to
  keep them;
- the port scan's connections, from the address of the machine the tool runs
  on, where a service or firewall logs connection attempts. An SSH server may
  log a closed connection before and after each check;
- on a server whose `sudo` takes rules from a directory service (such as
  SSSD or LDAP), the tool's look-up of the scanner account's own `sudo`
  rules: the directory service may refresh its cache of those rules as it
  answers, and if `sudo` can't reach it, `sudo` may mail the administrators
  about it (for the tool's own `sudo` as well as the look-up);
- where the server looks accounts up through systemd's user database (as Arch
  Linux and Omarchy do), `sudo` labels each of its own short-lived connections
  to that database: an attribute on the connection, held in memory; it leaves
  no record and nothing on disk;
- the system's ordinary session setup for the account: a per-login runtime
  area in memory (`/run/user/…`) and, on Ubuntu, its login-message files,
  including one small marker file (`.cache/motd.legal-displayed`) in the
  scanner account's home directory on its first login; where Ubuntu's
  Landscape client is installed, the login message's system summary also
  refreshes its cache and log file (under `/var/lib/landscape` and
  `/var/log/landscape`); on Red Hat Enterprise Linux 9 and later, and its
  rebuilds, a login session that lasts a few minutes also has the system
  record that the last boot succeeded (`/boot/grub2/grubenv`).

**The tool never removes, edits or suppresses any of these.** On a server
that may be compromised, changing logs destroys evidence, and it is exactly
what an attacker does. Instead, the tool recognises its own sessions (by
time, source address and key fingerprint) and leaves them out of its
findings.

## 6. Credentials

- SSH keys are used through an SSH agent, from a key file you name, or from a key
  the tool makes when you ask it to. That key has no passphrase, so daily checks
  can use it, and is kept in a file only the tool's account can read. It can act
  as an administrator on every server that accepts it, so protect the machine
  accordingly.
- If you keep the index in PostgreSQL, the address in the settings never holds
  a password: the tool refuses one that does. The password, if there is one,
  stays in your own `.pgpass` file.
- Passwords come from a prompt, a page of the web interface, the operating
  system's keyring, or a file this tool keeps. A typed one is kept in memory
  only for the run. None is ever written to logs or placed on a command line, where other users
  and audit logs could see it. A sudo password travels inside the encrypted SSH session.
- A server password you choose to save, so scheduled checks can run, is kept in a file only the
  tool's account can read, next to this machine's key. It isn't encrypted: a key kept on the same
  machine would protect it no better. Anyone who can read the key can read the password, so it
  protects a server no more than the key alone. Each one is saved for one account at one address
  and port, and is deleted when that server is removed or its settings point somewhere else.
- Every server's identity is checked on every connection. Someone has to
  accept a server's key the first time: on the command line by comparing the
  fingerprint it shows, and in the web interface by pasting the fingerprint from
  the server itself, which the tool compares with what the server offers. A
  changed key stops the run. This check cannot be switched off.
- The recommended setup is a dedicated scanner account that can log in only
  with a key, and whose sudo permission is limited to running the Python
  interpreter. That permission is equivalent to full administrator access.
  It is acceptable here because the program run is published, fixed, and
  fingerprinted with every collection, but your security team should know it
  and decide.
- The setup commands can also add the tool's key to an account already on the
  server, or to root, or make a new account whose sudo needs a password, where
  an organization's rules call for one of those. For an account whose sudo
  needs a password, new or existing, the key can't be limited to one program,
  so whoever holds both the key and that password can do anything the account
  can.

## 7. What is collected

Evidence from a server contains personal and sensitive information:
usernames, IP addresses, the domains of email addresses in mail logs (the
rest of each address is replaced by a fingerprint, see below), web addresses
that may include access tokens, and sometimes secrets typed into commands.

- **Only what the checks need.** Each part of the collector documents what it
  reads and why. The time window collected is limited (30 days by default).
- **Web server logs.** Web server *error* logs (nginx, Apache, PHP-FPM) are
  always collected, because attacks on web applications usually show there
  first. Full *access* logs, which record every visitor's request, are
  collected only if your organization chooses this during setup. In both,
  visitors' IP addresses are kept, since they are what an investigation
  follows. The values in web addresses' query strings and in referrers are
  replaced by a marker, with their names kept, except that a value matching
  a known attack pattern is replaced by a marker naming that pattern. User
  agents are cut to 256 characters, and secret masking always applies.
- **Programs started by web server accounts.** Where the server's audit
  system records program starts, those started by the web server's accounts
  (`www-data`, `apache`, `nginx`, and any your organization names) are
  collected, with their arguments masked like other command lines, because a
  web server starting a shell is one of the clearest signs of a break-in.
  Your organization can choose during setup to collect program starts for
  root, service accounts and accounts with administrator rights too, and,
  only with that, for ordinary users.
- **Package history and PHP settings.** The record of package installs,
  upgrades and removals (from dpkg's log or dnf's history, up to about a
  year back; package names, versions and times only) and the settings in
  PHP's configuration files (setting names and values, masked; comments
  left out), so a threat pack can tell when a fix arrived and whether a
  recommended setting is in place.
- **fail2ban's starts and bans.** From fail2ban's own log, when its server
  started and stopped and when it banned or unbanned: for each, the time (as
  written, and in UTC, flagged when the clocks going back make it uncertain),
  the jail's name when it is an ordinary one, fail2ban's process id and which
  log file it came from; and from its database, only the time of the newest
  ban it holds. Never the addresses it banned, nor anything else of its log
  lines or its database. It shows whether fail2ban's part of the firewall is missing
  because of a reboot or because it was removed.
- **Sites' own PHP settings.** In the web folders the tool already examines,
  the PHP setting lines of `.user.ini` and `.htaccess` files (setting names
  and values, masked; nothing else from those files), because a site can
  override a protective PHP setting there.
- **Mail logs.** Outgoing mail logs (Postfix, Exim) are collected, because
  mail sent from a compromised server is a common sign of misuse. Before they
  leave the server, every email address in them is changed: the part before
  the @ is replaced by a keyed fingerprint, made with a key your organization
  holds (created at setup), and the domain is kept. The same address always
  gives the same fingerprint, so volumes and new recipients can be counted
  without any address being shown. Someone who holds the key can check
  whether a given address appears (`checker mail-hash`); without it, the
  fingerprints can't be turned back into addresses. The key is sent to a
  server only for a collection, held in memory and never written there: it
  isn't sent before a first collection has shown that the server's `sudo`
  doesn't record its input, nor to a server whose `sudo` did so at its last
  collection; such a server's mail logs aren't collected.
  Message subjects and contents aren't in these logs and are never collected.
- **Shell history.** Information *about* history files (whether they exist,
  their size and dates, and whether history has been switched off) is always
  collected, because switching history off is a common way of covering
  tracks. The commands themselves are never collected.
- **Containers.** Where Docker or Podman runs, what each container is
  allowed to do is read from the runtimes' own state files, never by
  connecting to them: its name and image, whether it is privileged, its
  capabilities and devices, whether it shares the host's processes or
  network, and which host folders it mounts. A container's environment and
  labels, which often hold passwords and keys, are never collected.
- **Scheduled jobs and start-up files.** Crontabs and queued `at` jobs are
  collected as masked text, but each `at` job's stored copy of the
  submitting user's environment is left out; only the variable names are
  kept. Start-up files and systemd units in home directories are collected
  as metadata and a SHA-256 fingerprint only, unless your organization
  chooses during setup to collect their text too; then only for root,
  service accounts and accounts with administrator rights, unless you also
  enable it for ordinary users. Secret masking always applies. Where a
  systemd unit, a folder of its settings, or any of the system's start-up,
  cron or package-manager hook files or folders is a link to a place the
  collector doesn't otherwise read, the names and fingerprints of the files it
  leads to are collected too, even in a home directory; never their text.
- **Secret masking.** Before evidence leaves the server, the collector
  replaces text matching these patterns with a marker such as
  `[MASKED:password]`:
  - private key blocks (`-----BEGIN … PRIVATE KEY-----` to the matching end,
    for as long as the lines look like key material, so a fake start line
    cannot hide the lines after it);
  - values of settings and command options named like password, passwd, pwd,
    secret, token, api key, access key or auth (including `-p<password>` for
    MySQL clients);
  - HTTP `Authorization` headers and bearer tokens;
  - passwords inside web addresses (`scheme://user:password@host`);
  - password hashes in the standard crypt formats (`$1$`, `$2b$`, `$5$`,
    `$6$`, `$y$` and similar);
  - user names in failed-login records and messages that don't match a
    local account (a password is sometimes typed into the user-name box by
    mistake);
  - passwords given to command-line options that take one without saying
    so (for example `sshpass -p`, `redis-cli -a`, `curl -u user:password`,
    `docker login -p`, openssl's `pass:` and `htpasswd -b`), and values
    after key names such as `aws_secret_access_key`;
  - well-known credential formats, including cloud access keys, GitHub,
    Slack, Stripe and Anthropic API keys, and signed web tokens (JWTs).

  One exception: in `/etc/nsswitch.conf` and authselect's copies of it
  (`/etc/authselect/nsswitch.conf`, `/etc/authselect/user-nsswitch.conf`) only,
  a database line such as `passwd:     files sss systemd` is sent as it is,
  and so is a commented-out one (`# passwd:    db files`) when every word on it
  is a known source name. It names where accounts,
  groups and hosts come from, not a password, and masking it would hide a
  change of where accounts come from. A comment after it is still masked.

  Masking is pattern-based and cannot catch every secret. Treat collected
  evidence as sensitive even after masking. Reports state that masking ran
  and which rule version was used.

## 8. How evidence is stored

- **Encrypted.** Each collection is encrypted as it arrives, using the `age`
  encryption format, to a key created for your organization at setup. Keep
  that key's backup safe: without it, stored evidence cannot be read. A page of
  the web interface shows the key, as one line to paste into a password manager,
  to a person with full access who confirms with their password, and a code if
  two-factor sign-in is on. Each showing is recorded, and the key is never
  offered as a file.
- **Not backed up.** The tool keeps no copy of the evidence, or of the key,
  anywhere but on this machine. If the machine is lost, each server's history is
  lost with it, and the tool starts again from what each server looks like when
  it is next checked. A backup of the whole machine, such as a hosting
  provider's, holds the key and the evidence together, so whoever can restore it
  can read everything: protect it like the evidence.
- **Index.** An index records each collection's identifiers, times, status,
  size and fingerprints — never its content. It is a file on this machine or, if
  you choose, a PostgreSQL database. Whoever runs that database can read the parts
  that aren't encrypted: server names, times, file paths, hashes and sizes,
  status, the accounts and machine that ran each command, including the name of the person signed in, for anything done from the web interface, what purges took, the
  AI models used and their cost, and every settings change with its old and new
  values.
- **Tamper-evident.** Each collection carries fingerprints (SHA-256) of its
  contents and of the encrypted file, and a chain-of-custody record of who
  collected it, when, from which machine and from which server. Stored
  collections are never modified.
- **Retention.** Evidence, snapshots and reports are kept for 90 days by
  default. You can change the period. A `purge` command or a page of the
  web interface deletes everything stored for a server or a date range, and can
  delete whatever is past its retention period, which a daily check also does. An
  alert not yet delivered stays until it is; a purge doesn't reach copies of that
  database you keep, such as backups, replicas and archived logs, nor a moved
  store's old file that you chose to keep; the tool reminds
  you when anything is due. One exception: a server's current baseline, the
  collection later checks compare against, is kept until a newer one is
  accepted, because deleting it would hide changes made since. Data for a
  server removed from the inventory has no such exception. Each purge is
  recorded by identifiers, times and counts only, never content.
- **Reports are confidential documents.** They describe weaknesses an attacker
  could use, so they are encrypted to the same key as the evidence. Showing
  one (`checker report --open`) serves it to your browser from memory, on
  this machine only, without writing a plain copy. A report written as plain
  HTML on purpose (`--plain`), to hand on, is yours to protect: handle it
  like the evidence.
- **The web interface.** If you run it, it decrypts evidence in memory for each
  page, using the same key as the command line, and tells browsers not to keep
  the pages. So the web server can read everything the tool has stored, and
  anyone with an account can see every result: treat an account like access to the evidence itself. An account is either view only or has full access. A view-only account sees every result and all the evidence, and can change only its own password and two-factor sign-in. It keeps accounts with hashed passwords, sessions, and
  failed logins for 15 minutes (with their usernames and addresses) in its own
  owner-only file, and never evidence. It also keeps the name given to each person, which stays after they are removed because the activity record names them by it, and the hash of each unused invitation link, which works once, within 24 hours. By default only this machine can reach
  it, and it won't listen more widely without TLS.
  An account with full access can also add and change servers, after confirming with its
  password, and a code if two-factor sign-in is on. That includes making this
  machine's SSH key, naming any key file the web server can read, and choosing
  which Python runs as administrator on a server. So someone with full access could use those keys to log in elsewhere,
  or send the next typed password to a machine they control. The same confirmation lets it change what is collected and how long evidence is
  kept, delete stored evidence, show the evidence key, install a newer release, set or stop a daily check, turn the AI advisor on, choose how much is hidden from it, and stop threat
  packs or keep them off a server. Asking for the latest signed packs needs no
  confirmation. Apart from the daily check, which
  runs the tool's own fixed command and any notify command already set, anything
  that runs a command on this machine, or sends data or keys to another address,
  can only be changed on the command line. Each such
  change is recorded, but the record doesn't prevent it. Someone with full access can also add and remove people, and could make a new sign-in link for someone else and use it themselves; the activity record shows who made each link. Give full access only to people you would trust with the servers themselves, and view-only access only to people you would trust with the evidence.
  If you start a check from its pages, the web server starts the same run the
  command line does, connecting to your servers with the same settings. What
  that check reports is held in memory, not on disk, and holds no findings. A
  restart of the web server stops it. A daily check set from a page is different:
  it connects to your servers with nobody there, and keeps running when the web
  server is stopped, until someone stops it.
- **The activity record.** The web interface keeps a permanent record of who
  signed in and out, who viewed which server's results and evidence, and each
  action taken from its pages, with the time and the address it came from. It
  holds no evidence, and failed logins aren't in it. It can't be changed from
  the pages, but anyone with full control of the machine could alter it. It
  isn't removed by `purge` or by the retention period: to remove it, delete the
  web interface's file. If the record can't be written, for example on a full
  disk, viewing results and evidence still works, and those events go to the
  tool's error output instead; actions are refused. Signing out then clears
  only that browser: the session can stay valid on the server until it expires,
  up to 8 hours, and the page says so.
- **Two-factor sign-in.** The web interface's file also holds each account's
  authenticator secret and its unused recovery codes, in readable form, since
  the tool has to check codes against them. The file is readable only by the
  tool's owner, but a copy of it, or a backup, should be protected like a
  password. They aren't sent anywhere.
  If the index is in a PostgreSQL database, the web interface keeps these there too, instead of in its own file. Whoever runs that database, or holds a backup of it, can read them: passwords are hashed, but authenticator secrets and unused recovery codes are readable, and a session's key is what a browser presents to be signed in. So someone who can read these tables can sign in as anyone who is signed in, and someone who can change them can do anything an account can. Choose who runs that database accordingly, and protect its backups like passwords.

## 9. The optional AI advisor

The tool can use an AI model to explain an analysis, propose whitelist rules
for a person to review, suggest settings and host configuration for better
coverage, and advise on remediation. It works fully without it.

- **Your choice at setup.** The advisor stays off until someone turns it on.
  `checker init` asks and explains what would be sent and to whom, and so does the
  web interface's First setup page; until someone answers there, it stays off. Installations
  set up without anyone answering questions leave it off unless the
  configuration file turns it on. `checker config`, or the web interface's
  First setup or Settings page, changes the choice later, and every change made with either is
  recorded with when it was made. The command line records the machine account
  that made it, and the page's activity record names the person. Edits made to
  the configuration file by hand are not recorded.
- **Your account, your provider.** The advisor uses your organization's own
  account with the AI provider, or a model you run yourself on your own
  hardware. Data sent goes from your machine to that provider under your
  agreement with them. NouriLoop LLC does not pass it on, see it or keep it.
  The API key is read from where you keep it (an environment variable, the
  operating system's keyring, or a command such as a password manager's) only
  when a request is about to be sent; it is never written to the
  configuration, a log or the evidence store.
- **Only when asked.** Nothing is sent until an operator runs `checker
  advise`. `checker advise --show` prints exactly what would be sent, after
  redaction (apart from the placeholders' random tag, which each run draws
  afresh), and sends nothing; with a fallback model, it says who would receive
  the request but doesn't print that model's form of it. Before sending, the
  tool shows the likely cost and asks when it is above the limit your
  organization set, or when the cost isn't known.
- **What is sent:** the server's operating system and kernel version, the
  host's group in your inventory, findings with their titles, summaries, the
  accounts and paths they involve, scores and when they were first and last
  seen, how findings link into chains, short masked excerpts of the evidence
  behind them, notes on what the analysis is unsure of, the related whitelist
  rules, and the coverage gaps (which sources were missing, and how far back
  each log reaches). Never whole log files, and never passwords or keys.
  Whitelist rules are sent with the reasons written in them, so those reasons
  should describe the activity, not name people.
- **Redaction**, set by your organization:
  - *pseudonymize* (the default when the advisor is turned on) — server names
    and their domains, IP addresses, usernames, the host's group in your
    inventory, email addresses and SSH key fingerprints are replaced with
    placeholders such as `USER-2-7f3a` before sending, and restored on your
    machine when the answer returns. The placeholders are made fresh for each
    run, so the provider can't connect one run to another by name; your
    encrypted record keeps the request as it was sent. Names that appear only
    in free text (another company's domain in a log line, a person's name in a
    comment) aren't recognised, and common system accounts such as `root` are
    kept as they are, and so are the host's own group names (`wheel`, or ones
    your organization made); well-known system names such as `admin` and
    `backup` are kept too. Account names that are also ordinary words are
    replaced only where they stand as a name (after `user=`, in a sudoers or
    sudo log line, before `@`, and the like), so that an account named `log`
    or `web` doesn't take `/var/log` or the check `web.exploit` with it;
    except that an account in the host's account list (UID 1000 and up,
    another UID 0, or a home under `/home`) named with a word often given to
    a tool's account (`deploy`, `git`, `app`, `test`, `dev`) is replaced
    wherever it stands alone, though not inside a longer name
    (`python3-git`, `deploy.service`) or as part of a path (`/dev/null`).
    When the account list wasn't collected, those too are replaced only
    where they stand as a name;
  - *strict* — only the kinds of finding, counts, scores and kinds of coverage
    gap are sent;
  - *none* — excerpts are sent as collected (after secret masking).
- **Declined requests.** An AI model's safety checks may decline security
  content now and then. Your organization chooses what happens next: nothing
  more; a re-run on the model the same provider recommends for that kind of
  decline (the default, with Anthropic); or a re-run on a fallback model it
  names, which may be another provider's or its own. The fallback model
  receives the same request, with the same redaction and placeholders, and
  `checker config show` says who would receive it. The report names the model
  that declined and the model that answered.
- **Where it runs.** Organizations that must keep processing in one geography
  can set it (for example, the United States) where the provider offers that.
  A model on the machine running the tool is reached directly, never through a
  proxy.
- **Advice only.** The advisor cannot connect to any server and cannot change
  any setting, score or whitelist. Its proposals are written to a file for a
  person to review. A person can approve a proposal from the web interface,
  which first shows what it would hide and asks for their password, and records
  it in their name. Suggested settings are shown as commands for a person to
  run. The tool never offers a rule that whitelists a critical finding or
  one that is part of a chain; a model's suggestion of one is set aside, and
  the report says so. Every report section written by the advisor is labelled
  with the model, the redaction setting and the time, and says when the
  analysis it read isn't the one the report shows.
- **A record of what left.** Each request and its answer are stored encrypted
  with your evidence key, in an append-only record, so your organization can
  show afterwards exactly what was sent and to whom. They are deleted with the
  evidence they were about. A request quotes the host's baseline where a
  finding compares with it, so purging only the baseline leaves those quotes
  in later records until those are purged too. Whitelist proposals are files
  readable only by their owner, with real names in them, and are deleted with
  the same evidence while they keep the name they were written under; a copy
  moved or renamed, and rules copied into a whitelist, are yours to remove.
- **Untrusted text.** Log content can be written by attackers (for example, a
  username or web address crafted to mislead an AI). It is always passed to
  the advisor marked as data to examine, never as instructions, and every
  answer is checked against the evidence before anyone sees it.

## 10. What leaves your organization

Nothing, unless you choose one of these (two of them, the package downloads and the daily check for a newer
version, are on until you turn them off):

- the AI advisor (section 9);
- notifications from `checker run`, if you set a notify command: the tool
  runs your command on your machine and gives it a short summary in the
  tool's own words (host names, bands, check names, finding titles and the
  report's path; never evidence or text from a host); where that command
  sends it is your choice;
- the tool's index, if you keep it in a PostgreSQL database on a server outside
  your organization (section 8 says what it can read).
- the web interface's accounts, sessions, two-factor secrets and activity record, if the index is in a PostgreSQL database on a server outside your organization (section 8 says what that means).
- your web address, if you give one when installing: Apache asks Let's Encrypt for a certificate for that name
  and renews it before it runs out. Let's Encrypt checks that the name leads to the machine, and the name then
  appears in public certificate logs, where anyone can see it. Before that, the installer asks for one page by
  that name, to check it leads to the machine; if the name points somewhere else, that one request goes there,
  with nothing in it but a random path. The account it makes there gives `webmaster@`
  and the name as its contact, so nothing personal is sent, and nothing about your servers or evidence. If you
  type `auto` as the web address in Linode's form, the name is made at sslip.io, a public service that turns
  an address into a name, so the machine's address appears in public certificate logs and the name depends on
  that service.
- requests for the distribution's own packages for the PAM modules on your servers, and for configuration,
  start-up and repository files that were added or changed, to check them (on by default;
  `verify.enabled` turns it off). For each of these files, the tool's machine downloads the package the server
  says owns it, for the version the server says is installed (and, for a file that was added or changed, the
  version it had at the baseline), checks its signature with keys built into the tool,
  and compares the file: so that a routine update isn't reported as a break-in, and so that a module swapped
  before the first check shows. A package version is downloaded once, the first time any server has it, so
  after the first check of a fleet a request goes out only for a version not seen before. A package the
  distribution doesn't have (another vendor's, say) is asked about too, by its name and version, at most
  once a day: on Rocky Linux and AlmaLinux by asking their repositories and vaults for that file, on Arch and
  Omarchy by asking their repositories and Arch's archive for its signature, on Ubuntu
  only by reading the archive's lists (Launchpad isn't asked about a package that isn't in them).
  The requests go to Ubuntu's archive, and to Rocky Linux's and AlmaLinux's current repositories, or to mirrors
  you name for those (`verify.ubuntu_archive`, `verify.rocky`, `verify.almalinux`). For Arch and Omarchy they
  go to Arch's mirror (geo.mirror.pkgbuild.com) and, on Omarchy, to Omarchy's repository
  (pkgs.omarchy.org), whose package list is also downloaded once for each check of a server that has packages
  built on it (to see which take a name Omarchy's repository has) or packages a threat pack names for Arch (to
  see which are Omarchy's own builds); on Arch and Omarchy a file's whole package is
  downloaded, since its signature covers the whole file. For a version no longer in
  the current lists they also go to Ubuntu's dated copies (snapshot.ubuntu.com), with a question to Launchpad
  (api.launchpad.net) about when that version was published, to the Rocky Linux and AlmaLinux vaults, and to
  Arch's archive (archive.archlinux.org); a
  mirror you name doesn't replace these, and `verify.older_versions` turns them off. Each request names a public
  package file or list, and its release, version and architecture, and says it comes from `compromise-checker`
  and its version. Whoever runs those servers can therefore see that someone fetched, say, a given version of
  `libpam-modules` for Ubuntu 24.04, and the timing suggests that some server's PAM changed; no server's name
  or address, finding or evidence is sent. What was downloaded is kept on the tool's machine, so a package is
  fetched once for the whole fleet; the distributions' signed lists are deleted after 30 days unused. Without
  network access, or past the time downloads get (`verify.seconds_per_server`, `verify.seconds_per_run`), the
  change is reported as it always was, with a note saying it couldn't be checked.
- when someone presses "Find it for me" while connecting a server (a machine behind a router, whose address
  the servers see can't be known locally), one HTTPS request to api.ipify.org, which answers with the address
  it sees the request coming from. Nothing else is sent: no server's name or address. Like the tool's other
  requests it names itself `compromise-checker`, so that site can tell the address runs this tool. It's only
  asked on that press, never on its own. Otherwise the address is filled in from this machine's own routing table,
  which contacts nothing. For a server given by name, opening that step first asks this machine's DNS resolver
  for the name's address, the same question every check of that server asks.
- a request to GitHub once a day for the public list of this tool's releases, and for the signed descriptions of
  the newest one and of those you skipped, from the web interface when someone with full access opens a page,
  and from `checker update` when you run it. It carries nothing about your machine or servers beyond what any
  download does: the address it comes from. Which descriptions it asks for can show GitHub about which version
  you run. The setting `updates.check` turns it off; the Updates page can still ask when you choose. Installing
  an update then downloads that release and its dependencies from GitHub and PyPI.

The tool has no telemetry, usage reporting or licence check, and it never
contacts NouriLoop LLC on its own. The daily check for a newer version and the package downloads above are the
only things it fetches without being asked each time, and each can be turned off. Threat packs (section 11) are downloaded
only when someone runs `checker packs pull` or asks for them on a page of the
web interface, over HTTPS, from NouriLoop's public repository on GitHub or from
a mirror you name. That request carries
what any web request does, such as your address, and none of your evidence.

## 11. Threat packs and trust

Threat packs teach the tool about specific attacks seen in the wild that leave
signs on a server: which signs of attack to look for, when a server was open to
the attack (which package versions are vulnerable), and which settings help. A
pack is data, never code. It runs nothing on your servers and doesn't change
what the collector reads; it is applied on your own machine, to evidence
already collected.

**Signing.** Packs are published in a separate public repository and signed by
hand. NouriLoop LLC has two keys, both kept off any server: a root key, which
signs only the list of trusted pack keys, and a pack key, which signs packs. A
pack key that leaks or is lost can be replaced by a new list, without a new
release of the tool. The tool refuses any pack whose signature it cannot
verify, an older version of a pack it has already accepted, and changed content
under an old version number. Your organization can also sign its own private
packs with its own key and tell the tool to trust that key; those packs are
trusted only by your installation.

**What a pack changes.** A host found exposed to a pack's threat starts from a
higher probability of compromise, in proportion to how long it was exposed;
exposure alone is never treated as a sign of compromise. A pack can also add
findings of its own, and give more weight to the tool's built-in findings,
within fixed limits.

**Which servers.** Every pack in force applies to every server unless you say
otherwise. You can keep packs off a server, a group or all servers. Changes made
with the tool's commands or pages are recorded, with when they were made; pages
also record the person. Stopping a pack or putting it back from a page is in the
activity record. Edits made to its files by hand are not recorded. An analysis says which packs it applied, and which
it held back and why.

**Staying current.** The index of packs is signed again at least monthly, and
the tool warns when the copy it finds is more than 30 days old. It cannot tell
you about a pack it has not been able to download, so a site that never pulls
gets no new packs. A key's revocation also reaches you only through a pull or a
new release of the tool.

## 12. Security of the tool itself

- The collector and the rest of the tool are open source (AGPL-3.0), so
  anyone can inspect them.
- Releases and threat packs are signed.
- Dependencies are kept few and pinned.
- **What installing changes on the machine.** The installer makes an account for the tool that nobody can log in
  to, runs the tool's web interface as a service, and turns sleep off so a daily check isn't missed. It turns on
  a firewall that lets in only SSH, which closes what else a new system leaves open, and turns on the system's
  own automatic security updates, which never restart the machine. A firewall that's already running keeps its
  rules, unless it's still just as the system set it up, as Rocky's is from the start; that one is set up the
  same way as a new one. Only if the person installing says yes to each, it turns off SSH logins with a
  password, turns off SSH logins as root, and has SSH or the firewall hold off addresses that keep trying to log
  in. To decide whether those are safe, it reads SSH's log for which administrator accounts have logged in and
  how, and keeps nothing from it. It adds a small service that runs as root every hour and notes, for the web
  page, whether SSH still accepts passwords and whether an update is waiting for a restart. On a machine set up
  from Linode's form, that service also reads how many accounts the web interface has, from its own file, and
  takes the installer's note with the first-setup link off the console once there is one. With a web address,
  it also installs Apache from the system's own packages, opens ports 80 and 443 in the firewall, adds an hourly
  reload of Apache, and on Rocky lets Apache act as a proxy under SELinux. It also installs a small root service
  that starts when the tool's account leaves a request to install a newer release. That service reads nothing
  from the request: it copies the release into a folder only root can write, checking every file against the
  description the release key signed, refuses anything not newer than the running version or signed by another
  key, installs it beside the old version from those files alone, without contacting the network, and restarts
  the web interface, going back to the old version if the new one doesn't answer. Asking for an update from a
  page needs full access, the password again and a code if two-factor sign-in is on (given in the last three
  minutes: signing in counts), and is recorded. It says
  what it's doing at each step.
- Text collected from a server is treated as hostile, since a compromised
  server can write anything into its logs. In reports and the web interface it
  is escaped and invisible characters are shown, and pages run no scripts except
  those the tool ships and load nothing from other sites.
- To report a vulnerability in the tool, see `SECURITY.md`.

## 13. Your responsibilities

The tool gives you control of the data it collects, so these remain yours:

- having authority to assess the servers you check;
- telling staff or users about monitoring where your policies or local law
  require it;
- your agreement with any AI provider you choose to use;
- keeping the evidence encryption key and reports safe, securing the database
  server if you use one and deciding how long its backups are kept, and setting a
  retention period that meets your own obligations.

## 14. Limits of the tool, and responsibility for its use

- **No guarantee.** The software is provided under the AGPL-3.0 licence "as
  is", without warranty of any kind, and NouriLoop LLC's liability is limited
  as set out in sections 15 and 16 of that licence. Those licence terms are
  the binding ones; this section explains them in plain words.
- **Findings are estimates.** A probability of compromise is an informed
  estimate from the evidence available, not a certainty. A report with no
  findings does not prove a server is clean: attackers can avoid or remove
  evidence, logs may be missing, and no set of checks covers every technique.
  A high score is a reason to investigate, not proof of an intrusion.
- **Advice is advice.** Remediation guidance, whether from the tool's rules or
  the AI advisor, must be judged by qualified people against your own systems
  before anyone acts on it.
- **Use is the user's responsibility.** NouriLoop LLC does not control who runs
  the software or against which systems. Anyone who uses it, or a modified
  version of it, is responsible for having the authority to do so and for
  complying with the law. NouriLoop LLC is not responsible for unauthorized or
  unlawful use.
- **Modified versions.** This policy describes the software as NouriLoop LLC
  publishes it. A modified version may behave differently; the collector
  fingerprint stored with each collection shows whether the published
  collector was the one that ran.

## 15. Changes to this policy

Each release includes the policy that applies to it. Changes are listed in the
release notes, and any change that sends more data anywhere, or collects a new
kind of data by default, is called out at the top of those notes.

## 16. Contact

NouriLoop LLC, Astoria, Oregon. Security reports: security@nouriloop.com
(see `SECURITY.md`). Other questions: info@nouriloop.com.
