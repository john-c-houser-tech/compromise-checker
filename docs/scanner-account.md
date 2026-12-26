# Setting up a scanner account

The recommended way to let Compromise Checker into a server: a dedicated
account that can log in only with one key, only from the controller, can run
only one command, and can use sudo only for that command.

## What this account can do — read this first

The sudo rule below lets the account run the system Python interpreter as
root, with a program it supplies. **That is equivalent to full root access.**
It has to be: the collector reads files only root can read, such as the
authentication log.

What limits the risk:

- when the tool runs, the program is the published collector, and its
  SHA-256 fingerprint is stored with every collection, so you can check what
  the tool ran;
- the key works only from the controller's address, and can't open a shell,
  forward ports or run any other command (the `authorized_keys` options
  below);
- every use is logged by sshd and sudo, and the tool never removes those
  records.

What does **not** limit it: none of this restricts *what Python* the root
interpreter runs. Whoever holds the controller's key, connecting from the
controller's address, can run any code as root on every server set up this
way. The protection is keeping that key and that machine safe.

Your security team should know about the account and decide. Treat the
controller and its key as root credentials for the servers it checks.

The web interface's First setup page gives commands like these, filled in, for the usual case. It stops if
the account already exists, and leaves out `from=` if you don't give it an address, so the key then works
from anywhere.

## On each server (as an administrator)

Paste this all at once, with the controller's address in place of `ADDRESS` and the controller's public key
in place of `PUBLIC-KEY`: its type and the long word after it, without a name at the end. It's the same
script as the web interface's Help page has. It stops without changing anything if an account, a group, a
home folder or a sudo rule by this name is already there, or if the sudo rule doesn't check out.

```sh
sudo bash -eu <<'END_OF_SETUP'
stop() { echo "STOPPED: $1, so nothing was changed."; exit 1; }
id svc-maint > /dev/null 2>&1 && stop "an account called svc-maint already exists"
[ ! -e /home/svc-maint ] || stop "/home/svc-maint already exists"
getent group svc-maint > /dev/null && stop "a group called svc-maint already exists"
[ ! -e /etc/sudoers.d/svc-maint ] || stop "/etc/sudoers.d/svc-maint already exists"
# Sudo must find the same Python the rule names.
found=$(command -v python3 || true)
[ -n "$found" ] || stop "there's no python3 here"
[ "$(readlink -f "$found")" = "$(readlink -f /usr/bin/python3)" ] \
  || stop "another Python comes before /usr/bin/python3 here"
# The one thing it may run as an administrator, checked before anything is made.
rule=$(mktemp)
trap 'rm -f "$rule"' EXIT
echo 'svc-maint ALL=(root) NOPASSWD: /usr/bin/python3 -I -B -' > "$rule"
visudo -cf "$rule" > /dev/null || stop "the sudo rule didn't check out"

# The account: no password, so it can only log in with the key.
useradd --create-home --home-dir /home/svc-maint --shell /bin/sh --comment "Maintenance account 7316" svc-maint
passwd -l svc-maint > /dev/null

# Its key, limited to this machine's address and to one command.
install -d -m 700 -o svc-maint -g svc-maint /home/svc-maint/.ssh
echo 'restrict,from="ADDRESS",command="sudo -n -- python3 -I -B -" PUBLIC-KEY' \
  > /home/svc-maint/.ssh/authorized_keys
chown svc-maint:svc-maint /home/svc-maint/.ssh/authorized_keys
chmod 600 /home/svc-maint/.ssh/authorized_keys
if command -v restorecon > /dev/null; then restorecon -R /home/svc-maint/.ssh; fi

install -m 440 -o root -g root "$rule" /etc/sudoers.d/svc-maint
echo "Set up."
END_OF_SETUP
```

What the `authorized_keys` options do:

- `restrict` — no terminal, no port, agent or X11 forwarding.
- `from="…"` — the key works only from the controller's address.
- `command="…"` — whatever the client asks for, this is what runs. It is
  exactly the command the tool sends in its `nopasswd` sudo mode, so the key
  can't open a shell or run any other command. **It does not limit the
  program:** that interpreter runs as root whatever Python it is given on
  its input. Anyone holding this key, from the allowed address, can run any
  code as root. Protect it like a root credential.

`python3` is `/usr/bin/python3` on RHEL 9 and 10, Rocky, AlmaLinux,
Ubuntu 22.04 and later, Arch Linux and Omarchy. If `visudo` reports a problem,
fix it before logging out: a broken sudoers file can lock administrators out
of sudo.

**On Arch Linux and Omarchy,** do two things first, since a fresh install may
lack both: install Python and SSH's server, and start the server. Arch has no
partial upgrades, so the system is brought up to date with them. Arch's
`/etc/sudoers` already reads `/etc/sudoers.d`.

```sh
sudo pacman -Syu --needed python openssh
sudo systemctl enable --now sshd
```

The account is called `svc-maint` so that its name, its comment, its sudo rule's file and its key's comment
don't tell someone who gets into the server that a break-in checker watches it. That isn't a secret
from anyone who looks closely: the server's own logs show a program run as root at each check. It
isn't called `scanner` either: Arch already has a `scanner` group, for image scanners, and `useradd`
then won't make one (John, 2026-12-19). Accounts made under an old name, `compromise-checker` or
`scanner`, keep working: give the name with `--user`.

Signed threat packs cover Arch and Omarchy from version 0.3.10, where a pack has their versions; a report
says which other checks couldn't be made on a server.

## On the controller

```sh
checker hosts add web01 --address web01.example.org --user svc-maint --auth agent --sudo nopasswd
checker trust web01          # compare the fingerprint with the server's own:
                             #   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Use `--auth key --key PATH` instead of `--auth agent` to name a key file.
With `--auth agent`, a connection gets two extra minutes for the agent to
ask for its key's passphrase (gpg-agent's pop-up); a host that doesn't
answer at all then takes that much longer to give up on.

## Other set-ups

- **Logging in as root** (`--sudo root`): works, but most organisations
  forbid direct root login over SSH, and it gives up the separate audit trail.
- **sudo with a password** (`--sudo password`): for accounts without a
  `NOPASSWD` rule, typically administrators with a general sudo rule. The
  tool waits for sudo's own prompt before sending the password, so a password
  is never sent unless sudo asks for it. Python then starts with a one-line
  bootstrap (`python3 -I -B -c '…'`) that announces itself before reading the
  collector, and the collector is sent only after that announcement — proof
  that sudo accepted the password. The account's sudo rule must therefore
  allow `python3` with those arguments, and the forced `command=` option
  above can't be used in this mode.
- **Password SSH login** (`--auth password`): supported, not recommended.

## Removing access

```sh
sudo rm /etc/sudoers.d/svc-maint
sudo userdel --remove svc-maint
```

An account set up under the old name has `compromise-checker` in place of `svc-maint` in both commands. If the
web page made it, the file is `/etc/sudoers.d/compromise-checker-` and the account's name, and the server's page
under Manage has the right commands.
