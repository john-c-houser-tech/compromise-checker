"""First setup (plan 5.13b): a guided path for someone who has never done this. Progress is worked
out from what's really there, not stored apart from it, apart from the two things only a person can
say: that the evidence key is backed up, and that the choices were made."""

from __future__ import annotations

import ipaddress
import re
import shlex
from pathlib import Path
from typing import Any

import asyncssh
from markupsafe import escape

from checker.baseline import usable_bundles
from checker.evidence import (
    EvidenceError,
    Store,
    database_file,
    load_config,
    load_identity,
    store_exists,
)
from checker.files import atomic_write, locked
from checker.inventory import Host, hosts_file, load_inventory
from checker.transport import read_key_file, trusted_fingerprints
from checker.web import setting_forms
from checker.web.models import ActionRecord

KEY_SAVED = "said the evidence key is backed up"
SHOWED_KEY = "showed the evidence key"
CHOSE = "made the first setup choices"
_PLAIN_ACCOUNT = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
_PYTHON_NAME = re.compile(r"python3(\.[0-9]+)?")
_PYTHON_PATH = re.compile(r"(/[A-Za-z0-9._-]+)+")
# What a server's own files say about this tool: nothing that tells an intruder a break-in checker
# watches it (John, 2026-12-20; the account's name is manage.NEW_ACCOUNT). The account's comment and
# the key's also mark what these commands made, so they take away nothing else: the number is there
# so that no one else's account has the same comment by chance (agent review of #529). The old ones
# are 0.3.10's and earlier. These commands stay in the shell history of whoever pastes them, so
# setting an account up doesn't name the tool in any of them; taking one away has to.
_ACCOUNT_COMMENT, _OLD_ACCOUNT_COMMENT = "Maintenance account 7316", "Compromise Checker"
_KEY_COMMENT = "svc-maint"
_OLD_KEY_COMMENT = r"c[a-z]\{8\}e-c[a-z]\{5\}r"  # compromise-checker, for grep, not spelled out
SHORTEST_V4, SHORTEST_V6 = 16, 48  # a range wider than this hardly limits anything
WHAT_TO_TRY = (
    (
        "login refused",
        "The server refused this machine's login. The account may not be set up yet, the key it"
        " has may be a different one, or the address in its commands may not be this machine's.",
    ),
    (
        "sudo refused",
        "This machine logged in, but couldn't act as an administrator. The sudo rule may be"
        " missing, or Python may be somewhere else on that server.",
    ),
    (
        "cannot connect",
        "This machine couldn't reach the server. Check its address and port, and that it's on.",
    ),
    (
        "cannot read key",
        "The key file for this server can't be read. It has to be a key with no passphrase, in a"
        " file this tool's account can read, or use an SSH agent instead.",
    ),
    (
        "host key",
        "The server's identity hasn't been confirmed, or it has changed. Confirm it on the"
        " server's page.",
    ),
)


class KeyExists(Exception):
    """There's a key already: making another would lock this machine out of its servers."""


def key_path(base: Path) -> Path:
    return base / "keys" / "scanner_ed25519"


def key_path_if_made(base: Path) -> str:
    return str(key_path(base)) if key_path(base).is_file() else ""


def _said(action: str, target: str | None = None) -> bool:
    found = ActionRecord.objects.filter(action=action, outcome="done")
    return found.filter(target=target).exists() if target is not None else found.exists()


def this_key(base: Path) -> str:
    """Which key a confirmation of its backup is about: one made since hasn't been backed up."""
    return load_config(base).recipients[0]


def key_unsaved(base: Path) -> bool:
    """Whether to remind them. If it's here to lose, or was and is lost."""
    named = _evidence_key(base)
    return named is not None and (not named.is_file() or not _said(KEY_SAVED, this_key(base)))


def _evidence_key(base: Path) -> Path | None:
    """Where the settings say the private key is. None if it's kept away from this machine."""
    named = load_config(base).identity_file
    return Path(named) if named else None


def key_facts(base: Path) -> dict[str, Any]:
    """What the evidence key's page can say without the key: where it is, whether it's there, and
    whether anyone has said it's backed up."""
    named = _evidence_key(base)
    lost = named is not None and not named.is_file()
    return {
        "evidence_key": str(named) if named else "",
        "evidence_key_lost": lost,
        "key_saved": named is None or (not lost and _said(KEY_SAVED, this_key(base))),
    }


def evidence_key_line(base: Path) -> str:
    """The private key as the one line age wrote it, for pasting into a password manager, for a
    person who has just confirmed who they are. Read from the file each time, never kept."""
    named = _evidence_key(base)
    if named is None:
        raise EvidenceError("The evidence key isn't kept on this machine.")
    return str(load_identity(named))


def make_key(base: Path) -> str:
    """This machine's key for its servers: with no passphrase, so daily checks can use it, in a file
    only this account can read. Never replaces one. Returns its fingerprint, for the record."""
    path = key_path(base)
    with locked(path):
        if path.is_symlink() or path.exists():
            raise KeyExists("There's a key already, and replacing it would lock this machine out.")
        key = asyncssh.generate_private_key("ssh-ed25519", comment=_KEY_COMMENT)
        public = key.export_public_key("openssh").decode("ascii")
        atomic_write(path, key.export_private_key("openssh").decode("ascii"), 0o600)
        atomic_write(path.with_name(path.name + ".pub"), public, 0o644)
    return key.get_fingerprint("sha256")


def _public_key(host: Host) -> tuple[str | None, bool]:
    """The line for authorized_keys, without its options, and whether the key file has a
    passphrase. Never the private part. A locked key file gets no commands: a check nobody is
    watching can't type its passphrase, so nothing could sign in with it (John, 2026-12-19)."""
    if host.auth == "agent":
        if not host.agent_key:
            return None, False
        try:  # set by hand, one of a type asyncssh doesn't know is only a box to paste in again
            fingerprint_of(host.agent_key)
        except (ValueError, asyncssh.Error):
            return None, False
        return host.agent_key, False
    if host.auth != "key" or not host.key_path:
        return None, False
    try:
        key = read_key_file(host.key_path)
        return " ".join(key.export_public_key("openssh").decode("ascii").split()[:2]), False
    except asyncssh.KeyImportError as exc:
        return None, "passphrase" in str(exc).lower()
    except (OSError, ValueError, asyncssh.Error):
        return None, False


def fingerprint_of(public: str) -> str:
    return asyncssh.import_public_key(public).get_fingerprint("sha256")


def pasted_public_key(text: str) -> str:
    """An agent's key as pasted, made the type and base64 of one public key. ValueError, in words
    for the page, otherwise: never quoting what was pasted, which may be a private key."""
    lines = [line.strip() for line in text.strip().splitlines() if line.strip()]
    if any("PRIVATE KEY" in line for line in lines):
        raise ValueError(
            "That's a private key, which must never leave this machine's SSH agent or its file."
            " Paste the public half: the one line in the file ending .pub."
        )
    if len(lines) != 1:
        raise ValueError("Paste one public key: the one line in the file ending .pub.")
    try:
        key = asyncssh.import_public_key(lines[0])
    except (ValueError, asyncssh.Error):
        raise ValueError(
            "That isn't a public key. It's the one line in the file ending .pub, starting with"
            " ssh-ed25519, ssh-rsa or ecdsa-sha2."
        ) from None
    return " ".join(key.export_public_key("openssh").decode("ascii").split()[:2])


def _checked(base: Path, hosts: list[Host]) -> bool:
    """Whether a server in the list has a check that collected something. A failed connection
    records a check too, with nothing in it."""
    if not store_exists(base):
        return False
    store = Store(database_file(base), read_only=True)
    try:
        return any(usable_bundles(store, host.name) for host in hosts)
    finally:
        store.close()


def _unconfirmed(hosts: list[Host]) -> list[str]:
    found = []
    for host in hosts:
        try:
            if not trusted_fingerprints(host):
                found.append(host.name)
        except (OSError, ValueError, asyncssh.Error):
            found.append(host.name)
    return found


def _needs_a_key(hosts: list[Host]) -> bool:
    """A server that's meant to log in with a key file whose key can't be read."""
    return any(host.auth == "key" and _public_key(host)[0] is None for host in hosts)


def progress(base: Path, typed=None, version: str | None = None) -> dict[str, Any]:
    """`typed` and `version`: what a refused form of choices held, and what it started from."""
    hosts = load_inventory(hosts_file(base)).hosts
    evidence_key = _evidence_key(base)
    lost = evidence_key is not None and not evidence_key.is_file()
    made = key_path(base).is_file()
    unconfirmed = _unconfirmed(hosts)
    done = {
        "backup": evidence_key is None or (not lost and _said(KEY_SAVED, this_key(base))),
        "choices": _said(CHOSE),
        "key": made or (bool(hosts) and not _needs_a_key(hosts)),
        "server": bool(hosts),
        "ready": bool(hosts) and not unconfirmed,
        "check": _checked(base, hosts),
    }
    order = ("backup", "choices", "key", "server", "ready", "check")
    return {
        "done": done,
        "current": next((step for step in order if not done[step]), None),
        "evidence_key": str(evidence_key) if evidence_key else "",
        "evidence_key_lost": lost,
        "key_file": str(key_path(base)),
        "made": made,
        "hosts": [host.name for host in hosts],
        "unconfirmed": unconfirmed,
        "choices": setting_forms.first_choices(base, typed, version),
        "retention_days": load_config(base).retention_days,
    }


def what_to_try(lines: list[str]) -> list[str]:
    """A check's own words, and what they mean for someone setting up a server. Only the tool's own
    lines, and only the first phrase in each: what comes after it can be the server's words."""
    found = set()
    for line in lines:
        text = str(line)
        if not text.startswith("checker:"):
            continue
        places = [(text.find(phrase), phrase) for phrase, _ in WHAT_TO_TRY if phrase in text]
        if places:
            found.add(min(places)[1])
    return [advice for phrase, advice in WHAT_TO_TRY if phrase in found]


def _from_option(typed: str) -> tuple[str, str]:
    """(an address fit for authorized_keys, what's wrong with what was typed)."""
    text = typed.strip()
    if not text:
        return "", ""
    wrong = (
        "That isn't an address or a range. Type one address, such as 198.51.100.7, or a range"
        " with a slash, such as 198.51.100.0/24."
    )
    # An address, and a slash and a number of bits if it's a range: no netmask (255.255.255.0)
    # or host mask, which ip_network would also take, since the page says what's accepted.
    address, slash, bits = text.partition("/")
    if slash and not (bits.isascii() and bits.isdigit() and len(bits) <= 3):
        return "", wrong
    try:
        given = ipaddress.ip_address(address)
        # 198.51.100.7/24 means the range it's in, 198.51.100.0/24 (John, 2026-12-19).
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return "", wrong
    # An IPv4 address written as IPv6 (::ffff:198.51.100.7), with a range or without: what the
    # server sees is the IPv4 one, so the line wouldn't let it in.
    if getattr(given, "ipv4_mapped", None) or getattr(network.network_address, "ipv4_mapped", None):
        return "", wrong
    if "%" in text:
        return "", wrong
    if network.prefixlen < (SHORTEST_V4 if network.version == 4 else SHORTEST_V6):
        return "", "That range is too wide to limit anything: /16 is the widest, or /48 for IPv6."
    return str(network.network_address if network.num_addresses == 1 else network), ""


def kind_of(host: Host) -> str:
    """Which setup commands suit it: "new" makes an account with one sudo rule, "new-password" one
    whose sudo rule needs its password, "existing" adds this machine's key to an account already
    there, "root" adds it for root."""
    if host.sudo == "root":
        return "root"
    if host.account == "existing":
        return "existing"
    return "new" if host.sudo == "nopasswd" else "new-password"


def commands_for(base: Path, host: Host, typed_from: str) -> dict[str, Any]:
    """What to paste on the server, for the set-ups it has commands for (`kind_of`). One block that
    stops at the first thing wrong, since pasting line by line would carry on past a failure.
    Anything else is for the full guide, rather than a command that does harm. Everything shown is
    escaped here, since the pages' filter would cut these long lines."""
    address, problem = _from_option(typed_from)
    public, locked = _public_key(host)
    named = _PYTHON_NAME.fullmatch(host.python)
    usable_python = bool(named or _PYTHON_PATH.fullmatch(host.python))
    kind = kind_of(host)
    if kind == "root":
        plain = host.user == "root"
    else:
        plain = bool(_PLAIN_ACCOUNT.fullmatch(host.user)) and host.user != "root"
    context: dict[str, Any] = {
        "typed_from": escape(typed_from.strip()),
        "from_problem": problem,
        "address": address,
        "public": bool(public),
        "locked": locked,
        "fingerprint": fingerprint_of(public) if public else "",
        "plain_account": plain,
        "usable_python": usable_python,
        "usual_python": host.python == "python3",
        "kind": kind,
        "python": "",
        "commands": "",
        "removal": "",
    }
    if problem or not (public and plain and usable_python and kind):
        return context  # a refused address: not commands with no limit under the error
    python = f"/usr/bin/{host.python}" if named else host.python
    if kind in ("new", "new-password"):
        commands, removal = _new_account(host, public, address, python)
    else:
        commands, removal = _key_added(host, kind, public, address)
    context.update(commands=escape(commands), removal=escape(removal), python=python)
    return context


def _new_account(host: Host, public: str, address: str, python: str) -> tuple[str, str]:
    """A new account for this tool. With a sudo password (choice 2), the person pasting chooses it
    on the server, before anything is made, and it's set with chpasswd: never on a command line."""
    user = host.user
    asks = host.sudo == "password"
    options = ["restrict"]
    if address:
        options.append(f'from="{address}"')
    if not asks:
        # `sudo` finds the same interpreter by name, as the transport asks for it.
        options.append(f'command="sudo -n -- {host.python} -I -B -"')
    # With a password no command can be fixed: what sudo is asked carries a prompt of its own for
    # each check (checker.transport.remote_command), so the rule allows Python with -c instead.
    # The password is chosen on the server and set with chpasswd, never on a command line (step
    # 3b, 2026-12-19).
    line = f"{','.join(options)} {public} {_KEY_COMMENT}"
    if asks:
        rule = f"{user} ALL=(root) {python} -I -B -c *"
    else:
        rule = f"{user} ALL=(root) NOPASSWD: {python} -I -B -"
    rule_file = f"/etc/sudoers.d/{user}"
    old_rule_file = f"/etc/sudoers.d/compromise-checker-{user}"
    needed = "visudo useradd passwd getent su ssh-keygen" + (" chpasswd" if asks else "")
    chosen = (
        f"""
# Its password, typed here twice and never shown, before anything is made.
{{ : < /dev/tty; }} 2> /dev/null || stop "these need a terminal to ask for a password, $nothing"
echo "Choose a password for {user}. You'll save it on the server's page next."
# Asked again while empty: the Enter that ended the paste can be waiting. Both prompts look like
# password prompts to sudo, so a server that records what's typed under sudo but leaves out
# passwords leaves out both.
pw=""
for try in 1 2 3; do
  [ -z "$pw" ] || break
  IFS= read -r -s -p "Password for {user}: " pw < /dev/tty || true; echo
done
IFS= read -r -s -p "Password again: " again < /dev/tty || true; echo
[ -n "$pw" ] || stop "no password was typed, $nothing"
[ "$pw" = "$again" ] || stop "the two passwords weren't the same, $nothing"
unset again
"""
        if asks
        else ""
    )
    if asks:
        made = f"""# The account, with the password just chosen: sudo asks for it.
useradd --create-home --shell /bin/sh --comment "{_ACCOUNT_COMMENT}" {user}
printf '%s:%s\\n' {user} "$pw" | chpasswd \\
  || stop "the password wasn't taken. Take this away again, then paste these with another."
home=$(getent passwd {user} | cut -d: -f6)"""
        proof = f"""asked='sudo -k -S -p "" -- {host.python} -I -B -c pass'
printf '%s\\n' "$pw" | su -s /bin/sh {user} -c "$asked" > /dev/null 2>&1 \\
  || stop "sudo refused it. Take this away again, and see Other set-ups in this tool's Help."
unset pw
# A password that signs in over SSH, where the server allows that, from any address.
ways='tolower($1) ~ /^(password|kbdinteractive)authentication$/ {{ print tolower($2) }}'
allows=$(sshd -T -C user={user} 2> /dev/null | awk "$ways" || true)
case "$allows" in
  *yes*) echo "Note: this server lets accounts sign in over SSH with a password: {user} can too." ;;
esac"""
    else:
        made = f"""# The account: no password, so it can only log in with the key.
useradd --create-home --shell /bin/sh --comment "{_ACCOUNT_COMMENT}" {user}
passwd -l {user} > /dev/null
home=$(getent passwd {user} | cut -d: -f6)"""
        proof = f"""su -s /bin/sh {user} -c 'sudo -n -- {host.python} -I -B -' < /dev/null \\
  || stop "sudo refused it. Take this away again, and see Other set-ups in this tool's Help.\""""
    commands = f"""sudo bash -eu <<'END_OF_SETUP'
stop() {{ echo "STOPPED: $1"; exit 1; }}
nothing="so nothing was changed."
for needed in {needed}; do
  command -v "$needed" > /dev/null || stop "$needed isn't installed here, $nothing"
done
# Stop if this account is someone's, or a home is waiting for it with someone's files.
id {user} > /dev/null 2>&1 && stop "the account {user} already exists, $nothing"
home_base=$(useradd -D | sed -n 's/^HOME=//p')
[ ! -e "$home_base/{user}" ] || stop "$home_base/{user} already exists, $nothing"
! getent group {user} > /dev/null \\
  || stop "a group called {user} is already here, $nothing Name the account another way."
[ ! -e {rule_file} ] || stop "{rule_file} already exists, $nothing Name the account another way."
# Stop if sudo would find a different Python from the one the rule names.
found=$(command -v {host.python} || true)
[ -n "$found" ] || stop "there's no {host.python} here, $nothing"
[ "$(readlink -f "$found")" = "$(readlink -f {python})" ] \\
  || stop "another Python comes before {python} here, $nothing"
# The rule, checked before anything is made.
rule=$(mktemp)
trap 'rm -f "$rule"' EXIT
echo {shlex.quote(rule)} > "$rule"
visudo -cf "$rule" > /dev/null || stop "the sudo rule didn't check out, $nothing"
{chosen}
{made}

# Its key.
install -d -m 700 -o {user} -g {user} "$home/.ssh"
echo {shlex.quote(line)} > "$home/.ssh/authorized_keys"
chown {user}:{user} "$home/.ssh/authorized_keys"
chmod 600 "$home/.ssh/authorized_keys"
# Where SELinux is on, sshd can only read these with the right label.
if command -v restorecon > /dev/null; then restorecon -R "$home/.ssh"; fi
ssh-keygen -lf "$home/.ssh/authorized_keys" > /dev/null 2>&1 \\
  && [ "$(wc -l < "$home/.ssh/authorized_keys")" = 1 ] \\
  || stop "the key was damaged in pasting. Take this away again, then paste it unwrapped."

# The one thing it may run as an administrator, and proof that it can.
install -m 440 -o root -g root "$rule" {rule_file}
{proof}
echo "Set up. Copy from this line to the end into the server's page:"
for key in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$key" 2> /dev/null || true; done
END_OF_SETUP
"""
    removal = f"""sudo bash -eu <<'END_OF_REMOVAL'
# Only the account these commands made, which they marked.
case "$(getent passwd {user} | cut -d: -f5)" in
  "{_ACCOUNT_COMMENT}") rule={rule_file} ;;
  "{_OLD_ACCOUNT_COMMENT}") rule={old_rule_file} ;;  # made by an earlier version
  *) echo "STOPPED: {user} isn't an account these commands made, so nothing was changed."
     exit 1 ;;
esac
rm -f "$rule"
# One made by hand from an earlier version's Help: its rule and nothing else is in this file.
byhand=/etc/sudoers.d/compromise-checker
if [ -f "$byhand" ] && [ "$(cut -d ' ' -f1 "$byhand")" = {user} ]; then rm -f "$byhand"; fi
userdel --remove {user}
echo "Taken away."
END_OF_REMOVAL
"""
    return commands, removal


# The account's keys are changed by the account itself, never by root, so a link it made (its
# .ssh folder to /etc, say) can't send root's writes anywhere else (agent review of #453,
# 2026-12-19). Every stop comes before the changes, each of which swaps in a new file whole. A
# line is this machine's key by the key itself, whatever its options or comment, so one added by
# hand is replaced too, in authorized_keys2 as well, which sshd reads by default. grep reads the
# files as bytes (-a, LC_ALL=C), so a comment in another encoding can't make it print less, and a
# read error stops.
_EDIT_KEYS = """edit=$(cat <<'END_OF_EDIT'
stop() { echo "STOPPED: $1"; exit 1; }
nothing="so nothing was changed."
how=$1 home=$2 line=$3 blob=$4 others=${5:-}
main="$home/.ssh/authorized_keys"
more="$home/.ssh/authorized_keys2"
new=""
kept=$(mktemp)
kept2=$(mktemp)
trap 'rm -f "$kept" "$kept2" "$new"' EXIT
# Either comment these commands have marked their lines with: grep takes one pattern a line.
ours="[[:space:]]$blob[[:space:]]NEW_COMMENT"'$'"
[[:space:]]$blob[[:space:]]OLD_COMMENT"'$'
mine() {
  if [ "$others" = keep ]; then  # an agent's key: only the lines these commands added
    LC_ALL=C grep -a "$1" -e "$ours" -- "$2"
  else
    LC_ALL=C grep -a "$1" -e "[[:space:]]$blob[[:space:]]" -e "[[:space:]]$blob"'$' -- "$2"
  fi
}
if [ "$how" = add ] && [ "$others" = keep ]; then
  # Most likely the person's own key: replacing its line would limit it to Python.
  for file in "$main" "$more"; do
    [ -e "$file" ] || continue
    theirs=$(LC_ALL=C grep -a -e "[[:space:]]$blob[[:space:]]" -e "[[:space:]]$blob"'$' \\
      -- "$file" | LC_ALL=C grep -a -v -e "$ours" || true)
    [ -z "$theirs" ] || stop "this key already signs in here without these limits, in $file. \\
Adding them would limit it to Python. Use a key kept only for this tool, $nothing"
  done
fi
without() {
  [ -f "$1" ] && [ -r "$1" ] && [ -w "$1" ] \\
    || stop "$1 isn't a file this account can change, $nothing"
  rc=0
  mine -v "$1" > "$2" || rc=$?
  [ "$rc" -le 1 ] || stop "$1 couldn't be read, $nothing"
}
swap() {
  new=$(mktemp "$home/.ssh/.authorized_keys.XXXXXX")
  cat "$1" > "$new"
  chmod 600 "$new"
  mv -f "$new" "$2" || return 1
  new=""
}
in_main=no
in_more=no
if [ -e "$main" ]; then without "$main" "$kept"; if mine -q "$main"; then in_main=yes; fi; fi
if [ -e "$more" ]; then
  rc=0
  mine -q "$more" || rc=$?
  [ "$rc" -le 1 ] || stop "$more couldn't be read, $nothing"
  if [ "$rc" = 0 ]; then without "$more" "$kept2"; in_more=yes; fi
fi
if [ "$how" = remove ]; then
  [ "$in_main$in_more" != nono ] || stop "this machine's key isn't in $main, $nothing"
else
  printf '%s\\n' "$line" >> "$kept"
  [ -d "$home/.ssh" ] || mkdir -m 700 "$home/.ssh"
fi
if [ "$how" = add ] || [ "$in_main" = yes ]; then swap "$kept" "$main"; fi
if [ "$in_more" = yes ]; then
  swap "$kept2" "$more" || stop "$more couldn't be changed. Paste these again to finish."
fi
END_OF_EDIT
)
""".replace("NEW_COMMENT", _KEY_COMMENT).replace("OLD_COMMENT", _OLD_KEY_COMMENT)


def sshd_settings(user: str) -> str:
    """sshd's settings for the account, so a Match User block counts. Where a Match block needs
    the address a check comes from, sshd can't say, and only the server-wide ones are read. Newer
    OpenSSH prints the names in mixed case (alternate-model review of #453, 2026-12-19)."""
    return f"""command -v sshd > /dev/null || stop "sshd isn't installed here, $nothing"
settings=$(sshd -T -C user={user} 2> /dev/null || sshd -T 2> /dev/null || true)
[ -n "$settings" ] || stop "this server's SSH settings couldn't be read, $nothing"
setting() {{
  printf '%s\\n' "$settings" | awk -v k="$1" 'tolower($1) == k {{ $1 = ""; print substr($0, 2) }}'
}}
"""


# sshd has to read the files the commands change, and no other.
SSHD_READS = """reads=no
set -f
for file in $(setting authorizedkeysfile); do
  case "$file" in
    .ssh/authorized_keys | %h/.ssh/authorized_keys) reads=yes ;;
    .ssh/authorized_keys2 | %h/.ssh/authorized_keys2 | none) ;;
    *) stop "this server's SSH also reads keys from $file, which these don't change, $nothing" ;;
  esac
done
set +f
[ "$reads" = yes ] || stop "this server's SSH doesn't read .ssh/authorized_keys, $nothing"
"""


def _key_added(host: Host, kind: str, public: str, address: str) -> tuple[str, str]:
    """This machine's key for an account that's already there: someone's own, or root. Added
    beside its other keys, and an earlier line for it taken out first, so the one limit in force
    is the one just chosen."""
    user = host.user
    options = ["restrict"]
    if address:
        options.append(f'from="{address}"')
    if kind == "root":
        options.append(f'command="{host.python} -I -B -"')
    elif host.sudo == "nopasswd":
        options.append(f'command="sudo -n -- {host.python} -I -B -"')
    # With a sudo password, no command can be fixed: what sudo is asked carries a prompt of its
    # own for each check (checker.transport.remote_command).
    line = f"{','.join(options)} {public} {_KEY_COMMENT}"
    blob = public.split()[1]  # base64: nothing in it is special to grep
    # An SSH agent's key is most likely the person's own: a line for it these commands didn't add
    # stops them, and only their own lines are taken away (agent review of #456).
    others = "keep" if host.auth == "agent" else ""
    if kind == "root":
        checks = f"""for needed in sshd getent runuser ssh-keygen; do
  command -v "$needed" > /dev/null || stop "$needed isn't installed here, $nothing"
done
# Root has to be allowed to sign in with a key. These commands don't change that setting.
allowed=$(setting permitrootlogin | tr '[:upper:]' '[:lower:]')
[ "$allowed" != "no" ] \\
  || stop "this server doesn't let root sign in over SSH (PermitRootLogin no), $nothing"
command -v {host.python} > /dev/null || stop "there's no {host.python} here, $nothing\""""
    else:
        # With no password, what a check asks sudo is tried as the account: it works, logged as a
        # check's own would be, or the commands stop. With a password it isn't tried: sudo would
        # log the refusal, and a check reports that as a failed sudo. A check says itself when
        # sudo doesn't ask (transport._run).
        if host.sudo == "nopasswd":
            sudo_check = f"""as_it=(runuser -u {user} -- sudo -k -n -- {host.python} -I -B -)
"${{as_it[@]}}" < /dev/null > /dev/null 2>&1 \\
  || stop "{user} can't run {host.python} through sudo without a password here.\\
 Ask who runs it, or set this server to sudo with a password in this tool, $nothing\""""
        else:
            sudo_check = f"""sudo -n -l -U {user} -- {host.python} -I -B -c pass > /dev/null 2>&1 \\
  || stop "{user} can't run {host.python} as an administrator here. Ask who runs it, $nothing\""""
        checks = f"""for needed in sudo sshd getent runuser ssh-keygen; do
  command -v "$needed" > /dev/null || stop "$needed isn't installed here, $nothing"
done
id {user} > /dev/null 2>&1 || stop "there's no account called {user} here, $nothing"
[ "$(id -u {user})" != 0 ] \\
  || stop "{user} is root. Set this server up as root instead, $nothing"
{sudo_check}"""
    head = """stop() { echo "STOPPED: $1"; exit 1; }
nothing="so nothing was changed."
"""
    where = f"""home=$(getent passwd {user} | cut -d: -f6)
[ -d "$home" ] || stop "the home folder of {user}, $home, isn't there, $nothing"
"""
    settings, reads = sshd_settings(user), SSHD_READS
    commands = f"""sudo bash -eu <<'END_OF_SETUP'
{head}{settings}{checks}
{where}{reads}
# This machine's key, checked whole before anything is changed.
line={shlex.quote(line)}
blob={shlex.quote(blob)}
checked=$(mktemp)
trap 'rm -f "$checked"' EXIT
printf '%s\\n' "$line" > "$checked"
ssh-keygen -lf "$checked" > /dev/null 2>&1 && [ "$(wc -l < "$checked")" = 1 ] \\
  || stop "the key was damaged in pasting, $nothing Paste these again, unwrapped."

{_EDIT_KEYS}runuser -u {user} -- sh -eu -c "$edit" sh add "$home" "$line" "$blob" {others} || exit 1
# Where SELinux is on, sshd can only read these with the right label.
if command -v restorecon > /dev/null; then restorecon -R "$home/.ssh"; fi
echo "Set up. Copy from this line to the end into the server's page:"
for key in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$key" 2> /dev/null || true; done
END_OF_SETUP
"""
    removal = f"""sudo bash -eu <<'END_OF_REMOVAL'
# Only this machine's key: {user} and its other keys stay as they are.
{head}{where}blob={shlex.quote(blob)}
{_EDIT_KEYS}runuser -u {user} -- sh -eu -c "$edit" sh remove "$home" "" "$blob" {others} || exit 1
echo "Taken away."
END_OF_REMOVAL
"""
    return commands, removal
