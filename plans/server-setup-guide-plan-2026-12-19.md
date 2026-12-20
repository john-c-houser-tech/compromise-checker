# Guiding a new user through server setup (2026-12-19)

Draft 2. From John's UI test of 2026-12-19, playing a user who doesn't know what a key, a
passphrase or sudo is. Every decision below is John's, settled on 2026-12-19, one at a time. The
mockups he approved are on the design canvas "Compromise Checker: guided server setup mockups"
(Claude design artifact 29RLn8NJPHAViXhe9NhkaY).

## The problem

Add a server was a form of SSH settings: how it logs in, a key file path, how it gets
administrator rights. Nothing said which to pick, or why. The server's page then showed the
"Connect this server" commands for one combination only (a new account, this machine's key,
sudo with no password). Any other choice dropped them without a word. John chose "sudo, with a
password", which many organizations require, and got no server-side steps at all.

## Decisions

1. **Add a server starts with one question: which of these fits your server?** The full form stays
   behind "Set every detail yourself".
2. **Four choices.** Create an account for this tool, sudo with no password (recommended); create
   one that needs a password for sudo; use an existing account that needs a password for sudo;
   sign in as root (not recommended). Each shows its name and one sentence; Good for, The catch
   and Choose it if are folded under "More about this choice". Help keeps the full comparison and
   says why the password choices aren't safer.
3. **Every choice gets commands to paste on the server**, root included (its key is forced to the
   one program a check runs as root, and the commands stop if the server refuses root logins).
4. **A password choice gets a box to save the password.** For a new account the administrator
   chooses it while the commands run, and it's saved on the server's page; for an existing account
   it's typed on the short form.
5. **A saved password lives in a file only the tool's account can read, beside this machine's
   key** (`server-passwords.json`, mode 0600, one entry per account, address and port). No keyring:
   a web install runs as a background service with none to open. Not encrypted: a key on the same
   machine adds nothing. The security and privacy policy (§6) changes to say so.
6. **The address limit is its own page, step 1 of 2 of Connect this server.** "Where may it sign
   in from?", filled in with this machine's address: the local address it uses to reach that
   server, from the system's routing, with no outside service. One address or a range with a slash
   (/16 at widest, /48 for IPv6); the full list of what it takes sits behind "What else can I
   type?". 198.51.100.7/24 is taken as 198.51.100.0/24. "From any address" is the other choice,
   marked not recommended, with nothing to type.
7. **On a PC behind a router** the address can't be known locally, so the box starts empty, says
   why, and offers "Find it for me", which asks one named outside site, only on that click.
8. **Step 2 of 2 is the commands**, with the chosen address and a Change link at the top.

## Steps (one pull request each)

1. **The chooser, short forms, Help, and saved passwords.** `/manage/add` asks the question;
   `/manage/add?setup=<choice>` is its short form; `?setup=custom` is the full form. The short
   forms use this machine's key; without one they say to make it first. An existing account's
   password is saved before the server is added, and taken away if adding fails. A saved
   password goes when its server is removed or its settings point somewhere else. A form with a
   typed server password follows the rule for secret fields: after "Confirm it's you" it goes back
   to its short form, to type again.
2. **Connect, step 1: where it may sign in from.** Its own page, the routing address filled in,
   Find it for me on a PC behind a router, the accepted formats.
3. **Connect, step 2: commands for choices 2, 3 and 4**, and the password box on the server's
   page for choice 2.
4. **Never silent.** An unconfirmed server always shows Connect this server, with the next step
   even when no commands fit.
5. **Locked keys and SSH agents** for the full form: read `<key>.pub` when the key file has a
   passphrase; let an agent user paste the public half of their key.

## As built

- Step 1 (2026-12-19): set-ups `new-account`, `new-account-password`, `existing-account`, `root`
  in `checker/web/manage.py`; `password_source: saved` in `checker/inventory.py`; the file in
  `checker/credentials.py`. A scheduled check and the server's page treat a saved password like
  one in the keyring, and say "No password is saved for it yet" when there's none. The command
  line's `add-host` still offers prompt and keyring only. Until step 3, choices 2, 3 and 4 add
  the server but its page has no commands for them yet.
- The server page's "Its password" box, planned for step 3, came into step 1 after its review: a
  saved password goes when the server moves, and without the box only removing and adding it
  again would bring one back. A failed add puts back whatever was saved for that account before,
  and a password stays while another entry for the same account, address and port still uses it.
- After the second review and Copilot: an existing account's password is saved once the server is
  on the list, under the servers' lock, so a double click can't leave it without one. A set-up's
  own settings (sign-in, key, sudo; root's account) are taken from the set-up, whatever the form
  sends. A check started from a page asks for a password not saved yet, and a scheduled one says
  it's missing. Removing a server on the command line deletes its password too, and a password
  that can't be deleted is said, not passed over.
- Step 2 (2026-12-19): `checker/web/where_from.py`. An IPv6 address is filled in as its /64,
  since a desktop's IPv6 address is usually temporary; the note says any machine on that network
  can use the key, and the choice reads "Only from this address or network" (John). A server given by name is looked up when step 1
  opens (John, 2026-12-19: one DNS question on that page view, given up after two seconds). It's
  filled in only when every address the name has is reached from the same address of this
  machine's, since a connection tries the next when one fails; a name that doesn't resolve, or
  whose addresses disagree, starts empty, saying why, and nothing is guessed from the routing
  alone (alternate-model review). Find it for me is for an IPv4 server only, since its site
  answers with an IPv4 address. Behind a router, one sentence says a home or office address can
  change (John). A form other than the paste-back one never counts as an answer to step 1, and a
  box sent empty stays empty. Only the forms the page lists are taken: no netmask, and no IPv4
  address written as IPv6.
- Step 3, split in two (2026-12-19). 3a: a server's "Its account" setting, `account: new` or
  `existing` in `checker/inventory.py` (John: a setting, not a question on the commands step).
  Add a server sets it from the choice, and the full form and the server's settings show it.
  Choice 3 (an existing account) and choice 4 (root) get commands that add this machine's key
  beside the account's other keys, after checking, before any change, that the account is there
  and sudo lets it run Python (`sudo -l -U`), or that root may sign in over SSH (`sshd -T`); an
  earlier line for the same key goes first, so the one limit in force is the one just chosen.
  Root's key, and an existing account's with no sudo password, get a fixed command; one with a
  sudo password can't, since each check's sudo prompt is its own. Their removal takes out only
  this machine's key. The step 2 warning says the key can run anything as root for each of
  them. Proved in Ubuntu 24.04 and Rocky 9 containers: set up, a check's own sign-in, a rerun,
  a refused account, PermitRootLogin no, and the removal. 3b: choice 2's commands and password.
  After the agent review: the account's keys are changed as the account itself (`runuser`),
  never by root, so a link it made can't send root's writes elsewhere; grep reads them as bytes;
  and sudo is tried as the account, the way a check uses it, so a setting that doesn't match
  (sudo with a password where none is asked, or the reverse) stops with which to change. After
  the alternate-model review: this machine's key is found by the key itself, whatever its options
  or comment, and the commands stop unless sshd reads `.ssh/authorized_keys`.
  After the re-review: sshd's settings are read for the account (`sshd -T -C user=`, so a Match
  User block counts; a Match block that needs the connecting address can't be read, so that check
  is best effort) and without regard to case, since newer OpenSSH prints the names in mixed case;
  the commands stop unless sshd reads `.ssh/authorized_keys`, and nothing besides it and
  `authorized_keys2`, from both of which this machine's key is taken out. `sudo -l -U` is only for
  an account with a sudo password; with none, what a check asks is tried as the account. With a
  password, sudo isn't tried (side-agent note): sudo would log the refusal, and the first check
  would report it as a failed sudo. A check itself says when sudo doesn't ask.
- Step 3b (2026-12-19): choice 2. The commands ask for the new account's password on the
  server, from the terminal (`read -s`, twice), before anything is made, set it with `chpasswd`,
  and prove the rule with that password (`sudo -k -S`), so sudo logs a success and no failed
  attempt for the first check to report. Its rule is `python3 -I -B -c *`, without NOPASSWD, and
  its key has no fixed command, since each check's sudo prompt is its own. Where sshd lets
  accounts sign in with a password, they say this one can too. The password is typed back with
  what they printed, with the mockup's Keep the password choice: saved here, or the server set to
  ask each time; it's refused before the key is trusted when it's missing. The policy's sentence
  on a key that can't be limited now names a new account with a sudo password too. Proved in
  Ubuntu 24.04 and Rocky 9 containers: mismatched passwords, set-up, a check's own sign-in, no
  sudo failure logged, the password on no command line, rerun, removal, and the note.
- Step 3b, account name (John, 2026-12-19): the suggested name for a new account is now
  `compromise-checker`, not `scanner`, since Arch has a `scanner` group and `useradd` refused it
  (found by the alternate-model review in an `archlinux:latest` container). The commands, and
  Help's hand-made version, stop before anything is asked or made when a group of the name
  exists. Servers already on the list keep their names; `docs/scanner-account.md` uses the new
  name and drops its Arch work-around.
- Step 4 (2026-12-19): an unconfirmed server whose commands can't be made keeps its Connect this
  server box, saying why and what to change: the same words as the prepare page, from one macro
  (`parts.why_no_commands`). The fingerprint question below it is unchanged. A confirmed server,
  or one whose key changed, shows no box, as before.
- Step 5 (2026-12-19), changed with John's yes: a key file with a passphrase gets no commands from
  its `.pub`, since no unattended check can type the passphrase and nothing could sign in with
  them. Its Connect box says so and suggests this machine's own key first, then an SSH agent, with
  the note that checks then run only while that agent is running (a scheduled run carries the
  agent's socket from the session that set it up). An agent server gets a paste box: the pasted
  line is parsed with asyncssh, cut to type and base64, and kept as the server's `agent_key`
  through a consequential action, since the commands install whatever key is set. A private key
  pasted by mistake is refused and never shown again. Step 2 names the pasted key's fingerprint,
  with "Paste a different key".
