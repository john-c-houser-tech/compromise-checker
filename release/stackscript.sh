#!/bin/bash
# Compromise Checker @VERSION@ on a new Linode (installation plan I.7). This is Linode's "form":
# the fields below are what Cloud Manager asks, and nothing here is secret. (A field whose name has
# "password" in it would be shown masked, so the SSH-password question is named otherwise.) It
# downloads the release, checks the installer against the hash fixed in this script, and runs the
# same installer the pasted line does, with your answers. When it's done, the link for creating the
# first account appears above the login prompt in the Lish console, and in
# /var/log/compromise-checker-install.log, which only root can read.
#
# <UDF name="web_address" label="Web address" example="A name you own, such as checker.example.org. After this Linode is created, point that name's DNS record at the Linode's IPv4 address; the installer waits up to 30 minutes for it. For a trial, type auto to get a name at sslip.io made from the address (which then appears in public certificate logs)." />
# <UDF name="allowed" label="Addresses allowed to open the page (optional)" default="" example="Addresses or ranges, apart by spaces, such as 203.0.113.10 198.51.100.0/24: the office, say. Empty: anyone with an account." />
# <UDF name="root_login_off" label="Turn off SSH logins as root" oneOf="no,yes" default="no" example="Only done if another administrator account has logged in; otherwise the installer leaves it on and says why." />
# <UDF name="ssh_key_logins_only" label="Turn off SSH logins with a password" oneOf="no,yes" default="no" example="Only done once an administrator has logged in with an SSH key, which on a new Linode hasn't happened yet: the page then says how to turn passwords off later." />
# <UDF name="block_login_failures" label="Hold off addresses that keep failing to log in over SSH" oneOf="no,yes" default="no" />

set -u
LOG=/var/log/compromise-checker-install.log
[ -e "$LOG" ] || install -m 600 /dev/null "$LOG"  # it will hold the first-setup link: root only
# Everything goes to the root-only log; what goes on to the console (and whatever Linode keeps of it)
# has the first-setup link taken out, since the link makes the first account.
exec > >(tee -a "$LOG" | sed -u -E 's#(https?://[^ /]+)/s/[A-Za-z0-9_-]*#\1/s/(in the log and on the console)#g') 2>&1
echo "Compromise Checker @VERSION@: starting the install at $(date -u +%FT%TZ)."
finish() { sleep 1; exit "$1"; }  # a moment for tee to write the last lines

VERSION="@VERSION@"
INSTALLER_SHA256="@INSTALLER_SHA256@"
DOWNLOADS="@DOWNLOADS@"
WHEEL="checker-$VERSION-py3-none-any.whl"

stop() { echo "STOPPED: $1"; finish 1; }
command -v curl > /dev/null || stop "curl isn't on this image."
command -v python3 > /dev/null || stop "python3 isn't on this image."

work=$(mktemp -d) || stop "couldn't make a folder."
chmod 700 "$work"
for name in install.py release.json release.json.minisig requirements.lock "$WHEEL"; do
    curl --tlsv1.2 --proto-redir '=https' -fsSL --retry 5 --retry-all-errors --retry-delay 5 \
        --connect-timeout 20 --max-time 600 \
        "$DOWNLOADS/v$VERSION/$name" -o "$work/$name" \
        || stop "couldn't download $name from $DOWNLOADS. Check this Linode's internet, and the version."
done
# The hash is what protects the installer; it checks the rest against the release key's signature.
echo "$INSTALLER_SHA256  $work/install.py" | sha256sum -c - > /dev/null \
    || stop "install.py isn't the file this script was made for. Nothing was installed."

WEB_ADDRESS="$(echo "${WEB_ADDRESS:-}" | tr -d '[:space:]')"
if [ "${WEB_ADDRESS,,}" = "auto" ]; then
    # A Linode's own address is its public one. If that can't be read, ask a public service.
    address=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)
    [ -n "$address" ] || address=$(curl --tlsv1.2 -fsS -4 --max-time 15 https://api.ipify.org || true)
    [[ $address =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] \
        || stop "this Linode's address couldn't be told, so no name could be made."
    WEB_ADDRESS="${address//./-}.sslip.io"
    echo "Using the trial name $WEB_ADDRESS, which leads to this Linode's address. Like any name"
    echo "with a certificate, it appears in public certificate logs, and so does the address in it."
fi
[ -n "$WEB_ADDRESS" ] || stop "a web address is needed: this Linode has no browser of its own."

flags=(--new-machine --console-notice --web-address "$WEB_ADDRESS")
[ -n "${ALLOWED:-}" ] && flags+=(--allow "$ALLOWED")  # one argument: the installer splits it
[ "${ROOT_LOGIN_OFF:-no}" = "yes" ] && flags+=(--root-login-off)
[ "${SSH_KEY_LOGINS_ONLY:-no}" = "yes" ] && flags+=(--ssh-passwords-off)
[ "${BLOCK_LOGIN_FAILURES:-no}" = "yes" ] && flags+=(--block-login-failures)
@EXTRA_FLAGS@

cd / || exit 1
python3 -I "$work/install.py" --from "$work" "${flags[@]}" < /dev/null
code=$?
rm -rf "$work"
if [ $code -ne 0 ]; then
    echo "The installer stopped (exit $code). Log in over SSH and read $LOG; running the pasted line from the install page continues it."
    finish $code
fi
echo "Done at $(date -u +%FT%TZ). The link for the first account is above the login prompt in the Lish console."
finish 0
