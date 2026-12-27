"""Read-only proof on real servers (Phase 0, PR 0.7).

Creates a throwaway Linode per distribution, sets up the scanner account
exactly as docs/scanner-account.md says, records every file write made by
the scanner's login session with auditd, runs a real `checker collect`
against it, and fails if anything was written outside the traces disclosed
in the security and privacy policy §5. Every server it creates is deleted,
and servers left behind by a crashed run are swept up next time.

Run by hand, not in CI: it spends money (a Nanode is $0.0075 an hour) and
needs a Linode API token with Linodes: Read/Write only, from $LINODE_TOKEN or
1Password: name the item and vault in $CC_LINODE_OP_ITEM and $CC_LINODE_OP_VAULT.

    python tests/integration/readonly_proof.py [--distro ubuntu24.04 rocky9 | all] [--keep]
"""

import argparse
import asyncio
import contextlib
import importlib.util
import json
import os
import re
import secrets
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.request
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import asyncssh

from checker.analysis import load_official, parse_bundle
from checker.assess import analyze
from checker.bundle import walk_bundle
from checker.collect import collect_hosts
from checker.events import classify as classify_message
from checker.evidence import (
    Store,
    database_file,
    initialise,
    load_config,
    load_identity,
    mail_key,
    open_bundle,
)
from checker.inventory import Host
from checker.official import summary as official_summary
from checker.official import verifier_for
from checker.protocol import Limits
from checker.transport import fetch_host_key, trust_host_key
from checker.whitelist import load as whitelist_load

API = "https://api.linode.com/v4"
TAG = "compromise-checker-test"
LABEL_PREFIX = "cc-test-"
NANODE = "g6-nanode-1"
# Omarchy's packages at once are more than a Nanode's 1 GB holds: pacman was killed part-way
# (2026-12-26). 2 GB, $0.018 an hour.
SIZES = {"omarchy": "g6-standard-1"}
IMAGES = {
    "ubuntu24.04": "linode/ubuntu24.04",
    "ubuntu22.04": "linode/ubuntu22.04",
    "ubuntu26.04": "linode/ubuntu26.04",
    "rocky9": "linode/rocky9",
    "rocky10": "linode/rocky10",
    "arch": "linode/arch",
    # No Omarchy image on Linode, and Omarchy installs from its ISO only (its online installer
    # went in June 2026): an Arch server turned into Omarchy as the ISO does it (OMARCHY_SETUP).
    "omarchy": "linode/arch",
    "alma9": "linode/almalinux9",
    "alma10": "linode/almalinux10",
}
# Where the token lives in 1Password, if $LINODE_TOKEN isn't set.
OP_ITEM = os.environ.get("CC_LINODE_OP_ITEM")
OP_VAULT = os.environ.get("CC_LINODE_OP_VAULT")
SWEEP_AFTER = timedelta(hours=2)

# Writes a login (sshd, PAM, systemd, sudo) is allowed to cause: the traces
# the security and privacy policy §5 discloses. The collector itself must
# write nothing at all; anything else is a failure.
DISCLOSED = [
    (re.compile(r"^/run/sudo/ts/"), "sudo's timestamp record (memory)"),
    (re.compile(r"^/var/(db|lib)/sudo/lectured/"), "sudo's one-time notice marker"),
    (re.compile(r"^/(var/)?run/utmp$"), "login records"),
    (re.compile(r"^/var/log/(wtmp|btmp|lastlog)$"), "login records"),
    (re.compile(r"^/var/lib/(wtmpdb|lastlog)/"), "login records"),
    (re.compile(r"^/dev/kmsg$"), "a kernel log record"),
    (re.compile(r"^/dev/(null|tty|console)$"), "a device (nothing stored)"),
    (re.compile(r"^/run/user/\d+(/|$)"), "session setup: per-login runtime area (memory)"),
    (re.compile(r"^/sys/fs/cgroup/"), "session setup: control groups (kernel memory)"),
    (re.compile(r"^/proc/(self|thread-self|\d+)/"), "session setup: process settings (memory)"),
    (re.compile(r"^/sys/fs/selinux/"), "session setup: SELinux checks (kernel memory)"),
    (re.compile(r"^/run/motd\.dynamic(\.new)?$"), "Ubuntu login message (memory)"),
    (
        re.compile(r"^/home/[^/]+/\.cache(/motd\.legal-displayed)?$"),
        "Ubuntu login-message marker, first login only (disk)",
    ),
    (
        re.compile(r"^/var/(lib|log)/landscape(/|$)"),
        "Ubuntu login message: Landscape's system summary cache and log (disk)",
    ),
    (
        re.compile(r"^/boot/grub2/grubenv(\.\d+)?$"),
        "RHEL 9+ session: GRUB's boot-success flag (disk)",
    ),
    (
        re.compile(r"^/var/spool/postfix/maildrop/"),
        "sudo's mail to the administrators, queued for local delivery (disk)",
    ),
]
# The login message's Landscape system summary runs on Python too; its own
# writes are login machinery, judged by path like the rest, never the
# collector's.
_LOGIN_PYTHON = ("landscape-sysin",)
# Socket calls the audit rule also catches; they create no file.
_SOCKET_CALLS = {"bind", "connect", "sendto", "sendmsg"}
# Attribute changes on an already-open file carry no path in the audit log.
# Accepted only from systemd's per-user session manager, which creates and
# then locks down its own runtime sockets and directories at login.
_FD_ATTRIBUTE_CALLS = {"fchmod", "fchown", "fsetxattr"}
_SESSION_MANAGER = "/usr/lib/systemd/systemd"
# Arch's login (2026-12-18): these too, each on a file it had open, with no path and no
# device in the audit log, before the collector starts (which is judged first, by its own
# name): OpenSSH's per-session process (the session's terminal), systemd's executor starting
# the user's session manager, and sudo itself, before it starts Python. sudo only as the
# login's command runs it (its command line, the audit's PROCTITLE): the collector starts
# sudo too (`sudo -n -ll -U <account>`, its sudo rules), and any other change by that one is
# the collector's.
LOGIN_SUDO = "sudo -n -- python3 -I -B -"
# Omarchy (2026-12-18, traced on an Omarchy laptop): where accounts are looked up through
# systemd's user database (nsswitch's `systemd`), libsystemd labels each of its own varlink
# connections, `fsetxattr(<socket>, "user.varlink", "client")`, and probes once with
# "user.testxxx": an attribute on a socket, in memory, gone when it closes; no file. The
# collector's sudo listing looks the account up several times, so this one is accepted from it
# too, and only this call: no other write by it.
COLLECTOR_SUDO = "/usr/bin/sudo -n -ll -U scanner"
_LOGIN_ATTRIBUTE_CHANGES = {
    ("/usr/lib/ssh/sshd-session", "fchown"): ("sshd: the session's terminal", None),
    ("/usr/lib/ssh/sshd-session", "fsetxattr"): ("sshd: the session's terminal", None),
    ("/usr/lib/systemd/systemd-executor", "fsetxattr"): (
        "systemd starting the user's manager",
        None,
    ),
    ("/usr/bin/sudo", "fsetxattr"): (
        "sudo labelling a connection to systemd's user database (a socket, memory)",
        (LOGIN_SUDO, COLLECTOR_SUDO),
    ),
}
# systemd 256 and later: at login the user's session manager makes the
# placeholder nodes it masks paths with (InaccessiblePaths=) inside its own
# runtime area, through a directory handle, so the audit log has only the
# bare names. Accepted only from the session manager, only these names.
_PLACEHOLDER_CALLS = {"mkdirat", "mknodat", "linkat"}
_PLACEHOLDER_NAMES = {"/", "/inaccessible", "/dir", "/reg", "/chr", "/blk", "/fifo", "/sock"}
# The user-unit generators write links into their output directory under
# /run/user/<uid>/systemd, also through a handle.
_USER_GENERATORS = "/usr/lib/systemd/user-generators/"
PLACEHOLDERS = "session setup: the user manager's placeholder nodes in its runtime area (memory)"
# At a later login the user manager runs the generators again, first
# removing their earlier output (links and .wants directories), through a
# handle on that same in-memory directory.
_GENERATOR_OUTPUT = re.compile(r"^/?[^/]+(\.(service|target|socket|timer|path|mount)|\.wants)$")
REOPENED = "session setup: the user manager's open control-group files again (kernel memory)"
REGENERATED = "session setup: the user manager clearing its generators' earlier output (memory)"


# --- Linode API ------------------------------------------------------------------


def linode_token() -> str:
    token = os.environ.get("LINODE_TOKEN")
    if token:
        return token
    if not (OP_ITEM and OP_VAULT):
        sys.exit("Set LINODE_TOKEN, or CC_LINODE_OP_ITEM and CC_LINODE_OP_VAULT for 1Password.")
    for field_name in ("token", "credential", "password"):
        command = ["op", "item", "get", OP_ITEM, "--vault", OP_VAULT]
        command += ["--fields", f"label={field_name}", "--reveal"]
        result = subprocess.run(command, capture_output=True, text=True)  # noqa: S603
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    sys.exit(f"No LINODE_TOKEN and no 1Password item {OP_ITEM!r} readable with `op`.")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Following a redirect would hand the token to wherever it leads."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # so it's an HTTPError, as any other refusal


class Linode:
    def __init__(self, token: str) -> None:
        self._token = token

    def call(self, method: str, path: str, body: dict | None = None) -> dict:
        request = urllib.request.Request(  # noqa: S310 - fixed https URL
            API + path,
            method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.build_opener(_NoRedirect()).open(request, timeout=30) as response:
                text = response.read().decode()
        except urllib.error.HTTPError as exc:
            raise RuntimeError(
                f"Linode API {method} {path}: {exc.code} {exc.read().decode()}"
            ) from exc
        return json.loads(text) if text else {}

    def create(
        self,
        label: str,
        image: str,
        region: str,
        public_key: str,
        stackscript_id: int | None = None,
        stackscript_data: dict | None = None,
        tags: list[str] | None = None,
        size: str = NANODE,
    ) -> dict:
        """`tags`: instead of the proofs' own, for servers their sweep must leave alone (the
        demo fleet's, which carry an end date of their own)."""
        body = {
            "label": label,
            "type": size,
            "region": region,
            "image": image,
            "root_pass": secrets.token_urlsafe(32),  # required; never used (key login only)
            "authorized_keys": [public_key],
            "tags": [TAG] if tags is None else tags,
            "booted": True,
        }
        if stackscript_id is not None:
            body["stackscript_id"] = stackscript_id
            body["stackscript_data"] = stackscript_data or {}
        return self.call("POST", "/linode/instances", body)

    def create_stackscript(self, label: str, image: str, script: str) -> dict:
        """A private StackScript of this run's, for Linode's form route. Needs a token that may
        write StackScripts."""
        return self.call(
            "POST",
            "/linode/stackscripts",
            {"label": label, "images": [image], "script": script, "is_public": False},
        )

    def delete_stackscript(self, stackscript_id: int) -> None:
        self.call("DELETE", f"/linode/stackscripts/{stackscript_id}")

    def stackscripts(self) -> list:
        """Every StackScript the token can see, public ones included, page by page: a sweep
        looking for this run's mustn't miss one on a later page."""
        found, page, pages = [], 1, 1
        while page <= pages:
            answer = self.call("GET", f"/linode/stackscripts?page_size=500&page={page}")
            found.extend(answer.get("data", []))
            pages = int(answer.get("pages", 1) or 1)
            page += 1
        return found

    def get(self, linode_id: int) -> dict:
        return self.call("GET", f"/linode/instances/{linode_id}")

    def delete(self, linode_id: int) -> None:
        self.call("DELETE", f"/linode/instances/{linode_id}")

    def find(self, label: str) -> dict | None:
        return next((n for n in self.tagged() if n["label"] == label), None)

    def tagged(self) -> list[dict]:
        return [
            node
            for node in self.call("GET", "/linode/instances?page_size=500")["data"]
            if TAG in node["tags"] and node["label"].startswith(LABEL_PREFIX)
        ]


def sweep(api: Linode) -> None:
    """Delete test servers left behind by an earlier run that died."""
    now = datetime.now(UTC)
    for node in api.tagged():
        created = datetime.fromisoformat(node["created"]).replace(tzinfo=UTC)
        if now - created > SWEEP_AFTER:
            print(f"sweep: deleting leftover {node['label']} (created {node['created']})")
            api.delete(node["id"])
    for node in demo_past_its_date(api.call("GET", "/linode/instances?page_size=500")["data"], now):
        print(f"sweep: deleting {node['label']}, a demo server past its end date")
        api.delete(node["id"])


# The demo fleet (demo.py) can be left up for days, and nothing deletes it for its owner. Each of
# its servers carries the last day it may be up as a tag, and any proof's sweep takes those past
# theirs. One with no date it can read is left alone here: `demo.py` deals with those.
DEMO_TAG = "compromise-checker-demo"
DEMO_LABEL = "cc-demo-"
DEMO_UNTIL = "cc-demo-until-"


def demo_past_its_date(nodes: list[dict], now: datetime) -> list[dict]:
    past = []
    for node in nodes:
        if DEMO_TAG not in node["tags"] or not node["label"].startswith(DEMO_LABEL):
            continue
        for tag in node["tags"]:
            day = tag.removeprefix(DEMO_UNTIL)
            if tag != day and len(day) == 8 and day.isdigit() and day < now.strftime("%Y%m%d"):
                past.append(node)
                break
    return past


# Every server a run makes carries this run's token in its label, so the
# end-of-run sweep deletes its own and never another run's.
RUN = secrets.token_hex(3)


def strict(script: str) -> str:
    """A server script as one remote command: strict (-eu), and with no start-up files.
    Debian's bash reads /etc/bash.bashrc for a command run over ssh, and Ubuntu 22.04's
    reads $PS1, which -u refuses (the .NET pack's proof, 2026-11-09)."""
    return f"bash --norc --noprofile -eu -c {shlex.quote(script)}"


# Omarchy (plan A.6, John 2026-12-18): what Omarchy's ISO does to its target, done on the Arch
# server SETUP has just brought up to date. Omarchy's repository goes first, as Omarchy's
# pacman.conf has it, its key the one the checker pins (checker/verify/keys/omarchy.asc), so
# nothing is fetched unchecked; then the omarchy package and the ISO's base list, an owner
# account, and the two steps the ISO runs in its target: `omarchy-apply-system --first-install`
# and, as the owner, `omarchy-provision-user --first-install`. Two things differ for a server:
# its root is ext4, not btrfs, so Snapper's config is made from Omarchy's template rather than
# by `snapper create-config` (which needs btrfs); and ufw, which Omarchy turns on from the next
# boot with nothing let in, lets SSH in and is turned on now (SETUP's firewall step). Linode's
# kernel and boot stay: nothing reboots into Omarchy's. Packages come signed from the repository; an
# ISO install has some from its offline copy with a sha256 only, which this doesn't exercise.
# Omarchy's packages are built against its own copy of Arch, frozen at each Omarchy release, and
# every Omarchy machine's mirror list names it (Omarchy's mirrorlist-stable): Arch's live mirror
# was already past it on the first run (2026-12-18: Arch's hyprgraphics had moved to .so 7,
# Omarchy's hyprland needed .so 6). So the Omarchy server's Arch packages come from it too,
# from SETUP's first upgrade on; Linode's Arch image is older than it.
OMARCHY_ARCH_MIRROR = "https://stable-mirror.omarchy.org/$repo/os/$arch"
OMARCHY_SETUP = r"""
omarchy_keys=$(mktemp)
cat > "$omarchy_keys" <<'CC_OMARCHY_KEYS'
{omarchy_keys}
CC_OMARCHY_KEYS
pacman-key --add "$omarchy_keys" >/dev/null 2>&1
rm -f "$omarchy_keys"
for fingerprint in {omarchy_fingerprints}; do
    pacman-key --lsign-key "$fingerprint" >/dev/null 2>&1
done
sed -i '0,/^\[core\]$/s||[omarchy]\nServer = https://pkgs.omarchy.org/stable/$arch\n\n[core]|' \
    /etc/pacman.conf
grep -q '^\[omarchy\]$' /etc/pacman.conf
# Lists and system brought up together with Omarchy's keyring: no partial upgrade between.
again pacman -Syu --noconfirm --needed --ignore 'linux,linux-lts,linux-firmware*' \
    omarchy-keyring >/dev/null
# --ask 4: a package that conflicts with one the image has replaces it, as on the ISO's fresh
# target (pacman's --noconfirm would answer no and stop).
again pacman -S --noconfirm --needed --ask 4 omarchy >/dev/null
lists=/usr/share/omarchy/install
again pacman -S --noconfirm --needed --ask 4 \
    $(grep -hv '^[[:space:]]*\(#\|$\)' "$lists/omarchy-base.packages" \
        "$lists/omarchy-x86_64-only.packages") >/dev/null
useradd --create-home --groups wheel --shell /bin/bash owner
passwd -l owner >/dev/null
if [ ! -f /etc/snapper/configs/root ]; then
    install -D -m 644 /usr/share/omarchy/default/snapper/root /etc/snapper/configs/root
fi
# Each step logs to Omarchy's install log: what it said last goes with a failure.
omarchy-apply-system --install-user owner --first-install >/dev/null \
    || { tail -n 40 /var/log/omarchy-install.log >&2; false; }
# As the ISO runs it: the owner's own environment (not root's session and bus), mise offline.
runuser -u owner -- env -u XDG_RUNTIME_DIR -u DBUS_SESSION_BUS_ADDRESS HOME=/home/owner \
    MISE_OFFLINE=1 MISE_LOG_LEVEL=error \
    bash -c 'cd && /usr/share/omarchy/bin/omarchy-provision-user --first-install' >/dev/null
# Omarchy's pacman.conf, which omarchy-apply-system put in place, has [multilib], which Arch's
# leaves out: its list is fetched (from the same copy of Arch) before the proofs install more.
again pacman -Sy --noconfirm >/dev/null
# What a booted Omarchy runs, started now since nothing reboots: Omarchy only enables them.
# Not NetworkManager, systemd-resolved or greetd, which would take over Linode's network and
# console. Limine's snapshot sync goes: with no ESP and no btrfs it would restart forever.
for unit in docker.socket cups.socket avahi-daemon.service systemd-oomd.service \
        power-profiles-daemon.service; do
    systemctl start "$unit" 2>/dev/null || echo "proof setup: $unit not started" >&2
done
systemctl disable --now limine-snapper-sync.service >/dev/null 2>&1 || true
"""


def _omarchy_setup() -> str:
    keys = Path(__file__).resolve().parents[2] / "checker" / "verify" / "keys"
    return OMARCHY_SETUP.replace(
        "{omarchy_keys}", (keys / "omarchy.asc").read_text().strip()
    ).replace("{omarchy_fingerprints}", " ".join((keys / "omarchy.txt").read_text().split()))


def setup_script(distro: str, controller: str, scanner_key: str) -> str:
    """SETUP for a server of this distribution: the controller's address and the scanner's key
    filled in, and on Omarchy, OMARCHY_SETUP after Arch's packages."""
    omarchy = mirror = ""
    if distro == "omarchy":
        mirror = f"ARCH_MIRROR='{OMARCHY_ARCH_MIRROR}'\n"
        omarchy = _omarchy_setup()
    return mirror + SETUP.replace("# {omarchy}\n", omarchy).replace(
        "{controller}", controller
    ).replace("{scanner_key}", scanner_key)


def omarchy_only_script() -> str:
    """An Arch server made Omarchy by its own setup steps, and only SETUP's Arch part before
    them (its packages installed, none started; no scanner account, audit rules or planted
    services): the install proof's someone's own computer (plan O.1c)."""
    head = SETUP.split("# {omarchy}\n", 1)[0]
    return f"ARCH_MIRROR='{OMARCHY_ARCH_MIRROR}'\n" + head + _omarchy_setup()


def setup_timeout(distro: str) -> int:
    """Seconds SETUP may take: Omarchy's adds about 900 packages (6.5 GiB) and their hooks."""
    return 3600 if distro == "omarchy" else 1800


def setup_notes(stderr: str | bytes | None) -> list[str]:
    """What SETUP said it went on without (a container that didn't start), and why."""
    text = stderr.decode(errors="replace") if isinstance(stderr, bytes) else stderr or ""
    return [line for line in text.splitlines() if line.startswith("proof setup:")]


async def set_up(conn, setup: str, name: str, timeout: int = 1800) -> None:
    """Run SETUP on a new server, and say what it went on without: a proof that needed that
    part then fails for a reason that was printed."""
    try:
        # Room for the fetches' three tries: Arch's upgrade, its pacman steps, Docker's.
        done = await conn.run(setup, check=True, timeout=timeout)
    except asyncssh.ProcessError as exc:
        # What it said last, the failing command among it (SETUP's ERR trap): the exit status
        # alone doesn't say which step (the Arch run, 2026-12-18).
        text = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr
        for line in (text or "").splitlines()[-15:]:
            print(f"{name}: setup said: {line}")
        raise
    for line in setup_notes(done.stderr):
        print(f"{name}: {line}")


def run_label(distro: str) -> str:
    return f"{LABEL_PREFIX}{RUN}-{distro.replace('.', '')}-{secrets.token_hex(2)}"


def sweep_run(api: Linode) -> list[str]:
    """At the end of a run, delete any of its servers still there (one
    whose creation answer was lost, a run cut short), and any StackScript
    it made. One failed delete doesn't stop the others. Returns the servers
    it couldn't delete, those already gone left out."""
    left = []
    for node in api.tagged():
        if node["label"].startswith(f"{LABEL_PREFIX}{RUN}-"):
            print(f"sweep: deleting {node['label']}, left by this run")
            try:
                api.delete(node["id"])
            except Exception as exc:  # already gone, or the API is down: say so
                print(f"sweep: could not delete {node['label']}: {exc}")
                if not re.search(r"(^|: )404\b", str(exc)):
                    left.append(node["label"])
    try:
        scripts = api.stackscripts()
    except Exception:  # noqa: BLE001 - a token without that scope: nothing of ours is there
        return left
    for script in scripts:
        if script.get("mine") and str(script.get("label", "")).startswith(f"{LABEL_PREFIX}{RUN}-"):
            print(f"sweep: deleting StackScript {script['label']}, left by this run")
            try:
                api.delete_stackscript(script["id"])
            except Exception as exc:  # noqa: BLE001
                print(f"sweep: could not delete StackScript {script['label']}: {exc}")
    return left


REACH_AGAIN = 900  # seconds to wait for a server on the internet to answer again


def out_of_reach(exc: BaseException) -> bool:
    """Linode didn't answer, or not as it should (a 5xx), rather than refusing."""
    return isinstance(exc, OSError) or (
        isinstance(exc, RuntimeError) and bool(re.search(r": 5\d\d ", str(exc)))
    )


async def when_reached(call, *args):
    """What this call to Linode returns, waiting up to REACH_AGAIN for it to answer."""
    deadline, said = time.monotonic() + REACH_AGAIN, False
    while True:
        try:
            return await asyncio.to_thread(call, *args)
        except (OSError, RuntimeError) as exc:
            if not out_of_reach(exc) or time.monotonic() > deadline:
                raise
            if not said:
                print(f"waiting up to {REACH_AGAIN // 60} minutes for Linode: {one_line(exc)}")
            said = True
        await asyncio.sleep(15)


async def sweep_up(api: Linode) -> None:
    """`sweep_run`, waiting for Linode to answer. Failing is only said: the results matter more."""

    def swept() -> None:
        if left := sweep_run(api):
            raise ConnectionError(f"not deleted: {', '.join(left)}")

    try:
        await when_reached(swept)
    except (Exception, asyncio.CancelledError) as exc:
        print(
            f"{LEFT_RUNNING}: delete those labelled {LABEL_PREFIX}{RUN}- on Linode's site"
            f" ({one_line(exc) or 'stopped while waiting'})"
        )
        if isinstance(exc, asyncio.CancelledError):
            raise


# Said again at the end by calibrate.py, so each is on one line.
SECOND_TRY = "trying once more on a new server"
NO_SECOND_TRY = "not trying again"
LEFT_RUNNING = "SERVERS MAY STILL BE RUNNING"
SAY_AGAIN = (SECOND_TRY, NO_SECOND_TRY, LEFT_RUNNING)


def one_line(text: object) -> str:
    return " ".join(str(text).split())


def broke(distro: str, exc: BaseException) -> str:
    """What broke a proof off, for its result. Of a command on the server, which one and what it
    said last are printed ("exit status 1" alone names neither) and kept out of the result:
    calibrate.py writes that into docs/scoring.md, which is public."""
    if isinstance(exc, asyncssh.ProcessError):
        said = exc.stderr or exc.stdout or ""
        said = said.decode(errors="replace") if isinstance(said, bytes) else said
        said = one_line(said)[-300:] or "nothing"
        print(f"{distro}: broke off: {one_line(exc.command)[:80]!r} said: {said}")
    # Where: an error's text alone may name no place ("zip() argument 2 is shorter…"). The last
    # places in this repository, and where it was raised, often deep in a library.
    frames = traceback.extract_tb(exc.__traceback__)
    here = str(Path(__file__).resolve().parents[2])
    ours = [
        f for f in frames[:-1]
        if f.filename.startswith(here) and "site-packages" not in f.filename
    ]  # fmt: skip
    for frame in ours[-4:] + frames[-1:]:
        print(f"{distro}: broke off in {Path(frame.filename).name}:{frame.lineno} {frame.name}")
    return f"{type(exc).__name__}: {exc}"


# What the server of a proof that broke off may still say of why: whether it ran out of memory,
# killed something, or was only busy; what it logged as errors. A firewall's lines for the
# whole internet's scans are left out, and this side's address, which isn't for a log.
LAST_STATE = r"""
me=${SSH_CLIENT%% *}
say() {
    echo "== $*"
    timeout -k 1 5 "$@" 2>&1 | grep -av 'UFW ' | tail -n "$lines" | cut -c1-300 \
        | sed "s/${me:-no address}/(this side)/g"
}
lines=12
say uptime; say free -m; say cat /proc/pressure/memory
say ps -eo pid,etimes,stat,rss,args --sort=rss  # the largest last
say loginctl list-sessions --no-legend
lines=30
say dmesg --level=emerg,alert,crit,err,warn
say journalctl -b --no-pager -q -p err
say journalctl -b --no-pager -q -u sshd -u ssh -u systemd-oomd -u auditd
"""
LAST_STATE_WAIT = 60  # seconds, once connected
LAST_STATE_CONNECT = 30  # and to connect


async def last_state(distro: str, node: dict, known: Path, root_key) -> None:
    """Say what the server of a proof that broke off was doing, before it's deleted: Omarchy's
    first collection hung on 2026-12-26, and nothing was left to say why. Never fails, and
    takes a minute and a half at most, since the server is deleted next. A server too slow to
    finish is the likely case, so what it did say by then counts. Not asked of a proof that was
    stopped (Ctrl-C): its server is deleted at once."""
    cut = ""
    try:
        async with asyncio.timeout(LAST_STATE_CONNECT + LAST_STATE_WAIT):
            async with asyncssh.connect(
                node["ipv4"][0], username="root", client_keys=[root_key], known_hosts=str(known),
                agent_path=None, gss_host=None, config=None, connect_timeout=20,
            ) as conn:  # fmt: skip
                try:
                    said = await conn.run(
                        "sh -s", input=LAST_STATE, errors="replace", timeout=LAST_STATE_WAIT
                    )
                    if said.exit_status is None:
                        cut = "the connection was lost"
                except asyncssh.TimeoutError as slow:
                    said, cut = slow, f"no more came in {LAST_STATE_WAIT} seconds"
                for line in f"{said.stdout or ''}{said.stderr or ''}".splitlines():
                    print(f"{distro}: last state: {line}")
    except Exception as exc:  # out of reach, or not up yet: that is said too
        cut = f"it couldn't be read: {type(exc).__name__}: {exc}"
    if cut:
        print(f"{distro}: last state: cut short, {cut}")


class Answering:
    """A connection whose `run` raises when the connection was lost before the command ended.
    asyncssh returns what had arrived by then, with no exit status, even for `check=True`: that
    reads as a command that said nothing."""

    def __init__(self, conn):
        self._conn = conn

    async def run(self, *args, **kwargs):
        done = await self._conn.run(*args, **kwargs)
        if done.exit_status is None:
            raise ConnectionError("the connection was lost before the command ended")
        return done


async def with_packages_reached(distro: str, analyse, offline):
    """An analysis, done again while the servers it downloads packages from can't be reached (up
    to REACH_AGAIN): what couldn't be compared counts for more. `offline()` says whether."""
    deadline = time.monotonic() + REACH_AGAIN
    while True:
        analysed = await analyse()
        if not offline() or time.monotonic() > deadline:
            return analysed
        print(f"{distro}: package servers can't be reached; analysing again in 30 seconds")
        await asyncio.sleep(30)


# --- One distribution -------------------------------------------------------------------


@dataclass
class Result:
    distro: str
    passed: bool = False
    status: str = ""
    sources: list[str] = field(default_factory=list)
    audit: "Verdict | None" = None
    seconds: float | None = None
    peak_rss_kb: int | None = None
    home_text_files: int = 0
    missing: list[str] = field(default_factory=list)
    # The controller's own parse of the bundle (1.6): what a snapshot must
    # hold on any server, and (informational) whether the tool's own login
    # was recognised — behind NAT it can't be, by design.
    snapshot: list[str] = field(default_factory=list)  # must stay empty
    snapshot_incomplete: list[str] = field(default_factory=list)
    own_login_found: bool | None = None
    own_events: int = 0
    events: int = 0
    # `checker analyze` on a fresh server: no check may fail; its findings
    # (informational) show the false alarms a clean server raises.
    checks_failed: list[str] = field(default_factory=list)  # must stay empty
    findings: list[str] = field(default_factory=list)
    # Decision 2 (plan 2.4): reading the firewall never loads a kernel
    # module. Modules loaded or unloaded during the collection: must stay
    # empty. And which firewall was loaded, so which commands ran.
    modules_changed: list[str] = field(default_factory=list)
    modules_other: list[str] = field(default_factory=list)  # informational
    firewall_loaded: dict | None = None
    # Plan 2.7: mail events parsed (must be some), and anything that must
    # never leave the server found in the bundle: the mail key, or the
    # mailed address's local part (must stay empty).
    mail_events: int = 0
    # Calibration (plan 2.10): the clean bundle's score, with the proof's
    # whitelist and the base profile, and its compromise findings by band.
    probability: float | None = None
    band: str | None = None
    findings_by_band: dict = field(default_factory=dict)
    # Its login files against the distribution's signed packages, as `checker analyze` does it.
    official: dict = field(default_factory=dict)
    # Plan 2.7b: real `sudo -ll` output read as the collector reads it (off,
    # then on once the scanner's input is logged), and sudo's log line for
    # the lookup parsed as the own-session marking expects: problems found
    # (must stay empty).
    sudo_listing: list[str] = field(default_factory=list)
    root_mail: list[str] = field(default_factory=list)  # informational
    sudo_mail: str = ""  # sudo's security mail to root, if any
    mail_leaks: list[str] = field(default_factory=list)
    error: str | None = None

    def failures(self) -> list[str]:
        """What the proof had already found wrong, whatever broke it off afterwards."""
        audit = self.audit or Verdict()
        return [
            *(f"the collector wrote: {w}" for w in audit.collector),
            *(f"unexpected write: {w}" for w in audit.unexpected),
            *(f"firewall module changed: {m}" for m in self.modules_changed),
            *(f"left the server unmasked: {leak}" for leak in self.mail_leaks),
            *([f"scored {self.band}"] if self.band not in (None, "Low") else []),
            *(f"not collected: {m}" for m in self.missing),
            *self.checks_failed, *self.snapshot, *self.sudo_listing,
        ]  # fmt: skip


HOME_PATHS = ("/home/", "/root/")
# Evidence every real server must yield, so a pass also shows these reads
# happened: (module, record name) counts, and modules that must send a source.
EXPECTED_RECORDS = (
    ("login_records", "login_record"),
    ("kernel_modules", "kernel_module"),
    ("startup", "home_startup_file"),
    ("package_verify", "checksum_store"),
    ("system_files", "privileged_file"),  # passwd, su and the like on any server
    ("unusual_files", "walk_summary"),  # /tmp exists everywhere
    ("processes", "process"),
    ("processes", "socket"),  # sshd listens on every server
    ("network", "interface"),
    ("network", "firewall_loaded"),
    ("network", "fail2ban_log"),  # sent with or without a log
    ("network", "fail2ban_db"),  # sent with or without a database
    ("logging_state", "log_file"),
    ("logging_state", "audit_records"),
    ("logging_state", "mac_state"),
    ("software", "package"),
    ("software", "package_change"),  # the setup's own installs, in dpkg's log or dnf's history
    ("software", "signing_key"),
    ("mail", "mail_servers"),
    ("mail", "mail_queue"),  # Postfix, installed by the setup
    ("web_logs", "web_logs_summary"),
    ("web_logs", "exec_record"),  # the web account's program start, by the shipped rules
    ("containers", "container"),  # Docker's on Ubuntu, Podman's on the RHEL family
)
EXPECTED_SOURCES = ("system_journal", "boots", "auth_journal", "mail")
# The address the setup mails: its local part must never leave the server.
PROOF_MAIL_LOCAL = "proofmail"
# A value the setup puts in web requests' query strings and referrers:
# it must never leave the server either (policy §7).
PROOF_WEB_SECRET = "proofwebsecret"
# In a planted .user.ini and .htaccess (plan 4.4c): never in the bundle.
PROOF_SITE_SECRET = "proofsitesecret"

SETUP = r"""
# -E: the trap also fires in a function (again, when its last try fails).
set -Eeu
trap 'echo "proof setup: failed (status $?) at line $LINENO: $BASH_COMMAND" >&2' ERR
# Arch (plan A.6): everything the setup uses, in one go. Arch has no partial upgrades, so the
# system is brought up to date with them (docs/scanner-account.md), its keyring first (an image
# weeks old can't check newer packages otherwise). Not the kernel: a new one's modules replace
# the running one's, and Podman and nftables then can't load theirs until a reboot.
if command -v pacman >/dev/null 2>&1; then
    # A keyring the image left to its first boot is made here, not raced.
    [ -s /etc/pacman.d/gnupg/pubring.gpg ] || { pacman-key --init && pacman-key --populate; } \
        >/dev/null
    # Arch's own worldwide mirror first: the image's one (mirrors.kernel.org) timed out from
    # a new Linode (2026-12-18), and each step is tried again, pacman keeping what it fetched.
    # Omarchy's server takes Omarchy's own copy of Arch instead (ARCH_MIRROR, from
    # setup_script), and only it, as Omarchy's own list has it: a fetch that failed there once
    # would otherwise take Arch's live lists from the next mirror, newer than Omarchy's packages.
    mirror=${ARCH_MIRROR:-'https://geo.mirror.pkgbuild.com/$repo/os/$arch'}
    list=/etc/pacman.d/mirrorlist  # put first, an empty list included
    if [ -n "${ARCH_MIRROR:-}" ]; then
        echo "Server = $mirror" > "$list"
    else
        { echo "Server = $mirror"; cat "$list"; } > "$list.cc"
        mv "$list.cc" "$list"
    fi
    again() { "$@" && return 0; sleep 15; "$@" && return 0; sleep 15; "$@"; }
    again pacman -Sy --noconfirm --needed archlinux-keyring >/dev/null
    # Nor the firmware: a virtual machine loads none, and it is most of what an upgrade fetches.
    # On Omarchy, -uu: a package the image has newer than Omarchy's copy of Arch goes back to it.
    again pacman -Su${ARCH_MIRROR:+u} --noconfirm --needed \
        --ignore 'linux,linux-lts,linux-firmware*' >/dev/null
    # A new OpenSSH refuses new connections until sshd restarts (Arch's 9.8p1 news); its unit
    # kills only the listener, so this session stays.
    systemctl try-restart sshd
    again pacman -S --noconfirm --needed python sudo audit cronie at postfix nginx php-fpm \
        podman curl >/dev/null
fi
# {omarchy}
if ! command -v auditctl >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    (apt-get update -qq && apt-get install -y -qq auditd) >/dev/null \
        || dnf install -y -q audit >/dev/null
fi
systemctl enable --now auditd >/dev/null 2>&1 || service auditd start >/dev/null
# A firewall as servers often have one: on Ubuntu, ufw enabled and Docker
# running a container (iptables-nft rules: nft_compat is loaded, and the
# collector lists them; the module check guards that it loads nothing);
# firewalld is already on Rocky and Alma (native nftables).
# Omarchy has ufw too (its own rules, nothing let in): SSH is let in and ufw turned on as there,
# and its container is Podman's, as on Arch.
if command -v ufw >/dev/null 2>&1; then
    ufw allow 22/tcp >/dev/null && ufw --force enable >/dev/null
fi
if command -v ufw >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
    # Over IPv4, and tried again: Linode's mirror has timed out over IPv6 from a new server
    # (2026-11-10: "containerd ... Connection timed out [IP: 2600:"). What a failure said is
    # passed on, since the proof goes on without the container and would otherwise hide why.
    said=$( (DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 \
                -o Acquire::ForceIPv4=true -o Acquire::Retries=3 install -y -qq docker.io \
            && systemctl enable --now docker \
            && docker run -d --name cc-proof-web docker.io/library/nginx:alpine) \
            2>&1 </dev/null) \
        || { echo "proof setup: Docker not started" >&2
             printf '%s\n' "$said" | tail -5 | sed 's/^/proof setup:   /' >&2; }
fi
# Containers for the containers module (plan 2.9): Docker's above on Ubuntu;
# Podman with one running container on the RHEL family.
if ! command -v apt-get >/dev/null 2>&1; then
    said=$( ( (command -v podman >/dev/null 2>&1 || dnf install -y -q podman) \
            && podman run -d --name cc-proof-pod docker.io/library/alpine:latest sleep 7200) \
            2>&1 </dev/null) \
        || { echo "proof setup: Podman container not started" >&2
             printf '%s\n' "$said" | tail -5 | sed 's/^/proof setup:   /' >&2; }
fi
# The scanner account, exactly as docs/scanner-account.md sets it up.
# Arch has a "scanner" group already (image scanners): no group of its own then.
# Arch has a "scanner" group already (image scanners): a group of its own under another name
# then, as docs/scanner-account.md says (not useradd's default group, a person's on Arch).
own=
if getent group scanner >/dev/null; then
    groupadd --system compromise-checker
    own="--gid compromise-checker"
fi
useradd --create-home --shell /bin/sh --comment "Compromise Checker" $own scanner
passwd -l scanner >/dev/null
install -d -m 700 -o scanner -g "$(id -gn scanner)" /home/scanner/.ssh
printf '%s\n' 'restrict,from="{controller}",command="sudo -n -- python3 -I -B -" {scanner_key}' \
    > /home/scanner/.ssh/authorized_keys
chown scanner: /home/scanner/.ssh/authorized_keys
chmod 600 /home/scanner/.ssh/authorized_keys
echo 'scanner ALL=(root) NOPASSWD: /usr/bin/python3 -I -B -' > /etc/sudoers.d/compromise-checker
chmod 440 /etc/sudoers.d/compromise-checker
visudo -cf /etc/sudoers.d/compromise-checker >/dev/null
# Record every write, rename, delete or attribute change by the scanner's session.
uid=$(id -u scanner)
for arch in b64 b32; do
    auditctl -a always,exit -F arch=$arch -F perm=wa -F auid="$uid" -F success=1 -k cc-write \
        >/dev/null
done
# Something for the persistence modules to find: a user crontab, a queued
# at job, a start-up file and a user unit in a home.
export DEBIAN_FRONTEND=noninteractive
if ! command -v at >/dev/null 2>&1 || ! command -v crontab >/dev/null 2>&1; then
    (apt-get install -y -qq cron at) >/dev/null 2>&1 || dnf install -y -q cronie at >/dev/null
fi
systemctl enable --now atd >/dev/null 2>&1 || true
systemctl enable --now cronie >/dev/null 2>&1 || true  # Arch's cron
useradd --create-home --shell /bin/bash proofuser
echo '*/30 * * * * /usr/bin/true proof' | crontab -u proofuser -
(cd /tmp && echo 'echo proof' | PROOF_SECRET=not-for-the-checker at now + 2 hours >/dev/null 2>&1)
install -d -o proofuser /home/proofuser/.config/systemd/user
printf '[Service]\nExecStart=/usr/bin/true\n' > /home/proofuser/.config/systemd/user/proof.service
echo 'export PROOF=1' >> /home/proofuser/.bashrc
# A mail server, and mail for the mail module to find (plan 2.7): its log
# lines name proofmail, which must arrive only as a fingerprint.
if command -v apt-get >/dev/null 2>&1; then
    echo "postfix postfix/main_mailer_type select Local only" | debconf-set-selections
    echo "postfix postfix/mailname string proof.example" | debconf-set-selections
    apt-get install -y -qq postfix >/dev/null
elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q postfix >/dev/null
else
    # Arch's (installed above): local only, as Ubuntu's "Local only" is (nothing taken in from
    # outside, nothing sent out: mail for elsewhere bounces), a name of its own (the server's
    # may have no domain), and its aliases database, which it won't start without.
    postconf -e myhostname=proof.example inet_interfaces=loopback-only \
        default_transport=error relay_transport=error
    newaliases
fi
systemctl enable --now postfix >/dev/null 2>&1
printf 'Subject: proof\n\nproof\n' \
    | runuser -u proofuser -- /usr/sbin/sendmail proofmail@example.org
printf 'Subject: proof\n\nproof\n' | /usr/sbin/sendmail root
sleep 5
# A web server and PHP-FPM (plan 2.8), audit rules for the web accounts'
# program starts (docs/auditd-web.rules, lines for accounts that exist),
# requests with a secret in their query strings and referrer, and one
# program started by the web account.
if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx php-fpm >/dev/null
elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q nginx php-fpm >/dev/null
fi
systemctl enable --now nginx >/dev/null 2>&1
fpm=$(systemctl list-unit-files 'php*-fpm.service' --no-legend | awk '{print $1; exit}')
[ -n "$fpm" ] && systemctl enable --now "$fpm" >/dev/null 2>&1 || true
for account in www-data apache nginx http; do
    if id -u "$account" >/dev/null 2>&1; then
        for arch in b64 b32; do
            auditctl -a always,exit -F arch=$arch -S execve,execveat \
                -F euid="$account" -k cc-web-exec >/dev/null
        done
    fi
done
for path in '/?token=proofwebsecret' '/missing.php?id=proofwebsecret' '/x?f=../../etc/passwd'; do
    curl -s -o /dev/null -e 'https://ref.example/page?u=proofwebsecret' \
        "http://127.0.0.1$path" || true
done
# A site's own PHP settings (plan 4.4c): only their PHP lines are read.
mkdir -p /var/www/proof
printf 'upload_max_filesize = 9M\nmail.api_key = proofsitesecret\n' > /var/www/proof/.user.ini
printf 'RewriteRule ^x$ /proofsitesecret\nphp_flag session.upload_progress.enabled off\n' \
    > /var/www/proof/.htaccess
# The web account: Ubuntu's www-data, Rocky's nginx, Arch's http.
for web in www-data nginx http; do id -u "$web" >/dev/null 2>&1 && break; done
runuser -u "$web" -- /usr/bin/date >/dev/null  # recorded, and nothing a check flags
# Something for the collector to find in the authentication log.
logger -p authpriv.notice "compromise-checker read-only proof: marker" || true
"""


async def wait_for_ssh(host: Host, known: Path, deadline: float) -> None:
    while True:
        try:
            check = await fetch_host_key(host, known)
            trust_host_key(host, check, known)  # first use: a brand-new throwaway server
            return
        except Exception:
            if time.monotonic() > deadline:
                raise
            await asyncio.sleep(5)


_RECORD = re.compile(r"^type=(\w+) msg=audit\(([\d.]+:\d+)\):\s*(.*)$")
_FIELD = re.compile(r'(\w+)=("[^"]*"|\S+)')
# Fields audit hex-encodes when the value has spaces or unusual characters.
_ENCODED = {"name", "comm", "exe", "cwd", "proctitle"}


def _value(key: str, raw: str) -> str | None:
    if raw.startswith('"') and raw.endswith('"'):
        return raw[1:-1]
    if raw == "(null)":
        return None
    if key in _ENCODED and re.fullmatch(r"(?:[0-9A-F]{2})+", raw):
        return bytes.fromhex(raw).decode("utf-8", errors="replace")
    return raw


def parse_audit(text: str, syscalls: dict[tuple[str, str], str] | None = None) -> list[dict]:
    """Events from `ausearch --raw`, which keeps every value intact: names with
    spaces or odd characters arrive hex-encoded instead of split. Each event
    has comm, exe, syscall (named via `syscalls`, keyed by arch and number)
    and its PATH records with their types, made absolute against the event's
    working directory — which is only a guess for a relative name used
    through a directory handle (mkdirat with a dirfd): each path also keeps
    its raw name and its device, so a rule can tell."""
    records: dict[str, dict] = {}
    order: list[str] = []
    for line in text.splitlines():
        match = _RECORD.match(line.strip())
        if not match:
            continue
        kind, serial, rest = match.groups()
        if kind not in ("SYSCALL", "PATH", "CWD", "PROCTITLE"):
            continue  # e.g. CONFIG_CHANGE from adding the audit rules, EOE
        fields = {key: _value(key, raw) for key, raw in _FIELD.findall(rest)}
        if serial not in records:
            records[serial] = {"syscall": None, "paths": [], "cwd": None, "proctitle": None}
            order.append(serial)
        event = records[serial]
        if kind == "SYSCALL":
            number = fields.get("syscall", "?")
            event["syscall"] = (syscalls or {}).get((fields.get("arch", ""), number), number)
            event["comm"] = fields.get("comm") or "?"
            event["exe"] = fields.get("exe") or "?"
            event["pid"], event["ppid"] = fields.get("pid"), fields.get("ppid")
            event["args"] = [fields.get(a) for a in ("a0", "a1", "a2", "a3")]
        elif kind == "CWD":
            event["cwd"] = fields.get("cwd")
        elif kind == "PROCTITLE":
            # The command line, its arguments NUL-separated.
            event["proctitle"] = (fields.get("proctitle") or "").replace("\x00", " ").strip()
        elif kind == "PATH":
            event["paths"].append(
                (fields.get("name"), fields.get("nametype"), fields.get("dev"), fields.get("mode"))
            )
    events = []
    for serial in order:
        event = records[serial]
        if event["syscall"] is None:
            raise ValueError(f"audit event {serial} has no SYSCALL record")
        paths = []
        fd_modes = []  # a call on an open file: a PATH record with no name, its mode only
        for raw, kind, dev, mode in event["paths"]:
            if raw is None:
                if mode is not None:
                    fd_modes.append(mode)
                continue
            name = raw
            if not raw.startswith("/") and kind != "UNKNOWN" and event["cwd"]:
                name = event["cwd"].rstrip("/") + "/" + raw
            paths.append((name, kind, {"raw": raw, "dev": dev, "mode": mode}))
        events.append(
            {
                "syscall": event["syscall"],
                "comm": event["comm"],
                "exe": event["exe"],
                "cwd": event["cwd"],
                "proctitle": event["proctitle"],
                "pid": event.get("pid"),
                "ppid": event.get("ppid"),
                "args": event.get("args"),
                "fd_modes": fd_modes,
                "paths": paths,
            }
        )
    return events


@dataclass
class Verdict:
    collector: list[str] = field(default_factory=list)  # must stay empty
    unexpected: list[str] = field(default_factory=list)  # must stay empty
    disclosed: list[str] = field(default_factory=list)
    sockets: list[str] = field(default_factory=list)  # informational


# Filesystems that live in memory, as the session's runtime areas do. A
# device number alone can't tell: btrfs, overlayfs, NFS and FUSE use
# anonymous (major 0) devices too.
MEMORY_FILESYSTEMS = {
    "tmpfs",
    "ramfs",
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "devtmpfs",
    "devpts",
    "mqueue",
    "securityfs",
    "debugfs",
    "tracefs",
    "configfs",
    "bpf",
    "pstore",
    "hugetlbfs",
    "fusectl",
}


CONTROL_GROUPS = {"cgroup2"}


def devices_of(mountinfo: str, types: Iterable[str] = MEMORY_FILESYSTEMS) -> set[str]:
    """The devices of the in-memory filesystems (or those of `types`) in /proc/self/mountinfo,
    written as audit writes them (hex major:minor, `00:2a`)."""
    devices = set()
    for line in mountinfo.splitlines():
        fields = line.split()
        if " - " not in line or len(fields) < 3:
            continue
        fstype = line.split(" - ", 1)[1].split()[0]
        major, _, minor = fields[2].partition(":")
        if fstype in types and major.isdigit() and minor.isdigit():
            devices.add(f"{int(major):02x}:{int(minor):02x}")
    return devices


def _in_memory(info: dict, memory: set[str]) -> bool:
    """On an in-memory filesystem, by the server's own mount table; with
    none known, nothing is (fail closed)."""
    return str(info.get("dev") or "").lower() in memory


def _in_memory_relative(info: dict, memory: set[str]) -> bool:
    return not info["raw"].startswith("/") and _in_memory(info, memory)


def _by_command(commands: str | tuple[str, ...] | None, event: dict) -> bool:
    """Whether an accepted change's command line is the event's: any, one, or one of several."""
    if commands is None:
        return True
    return event.get("proctitle") in ((commands,) if isinstance(commands, str) else commands)


def _sockets_only(event: dict) -> bool:
    """For sudo's label: the open file the call changed is a socket, by the mode its nameless
    PATH record carries (the kernel's audit of an fd call; S_IFSOCK is 0140000). None recorded:
    accepted as before, and the report shows no type (#432's review)."""
    if event["exe"] != "/usr/bin/sudo":
        return True
    return all(str(mode).startswith("0140") for mode in event.get("fd_modes") or [])


def _whose(event: dict) -> str:
    """For a write the proof doesn't know: the command line that made it and its process and
    parent, so a run's report says which program to look at (Omarchy's first run, 2026-12-18,
    had a sudo whose command line wasn't the login's, and nothing more to go on)."""
    parts = []
    if event.get("proctitle"):
        parts.append(f"command: {event['proctitle']}")
    if event.get("pid"):
        parts.append(f"pid {event['pid']}, parent {event.get('ppid') or '?'}")
    if event.get("fd_modes"):
        parts.append(f"open file's mode {', '.join(event['fd_modes'])}")
    # What tells a file on disk from one in memory, and a new file from an opened one: the names
    # as audit has them (a relative one is through a directory handle), and the call's arguments
    # (Arch's systemd opening "/", 2026-12-26, couldn't be judged without them).
    if event.get("pid") and event.get("paths"):
        named = (
            f"{info['raw']!r} {kind} on {info.get('dev')} mode {info.get('mode')}"
            for _, kind, info in event["paths"]
        )
        parts.append(f"cwd {event.get('cwd')}; names: {', '.join(named)}")
    if any(event.get("args") or []):
        parts.append(f"arguments {' '.join(a or '?' for a in event['args'])}")
    return f" [{'; '.join(parts)}]" if parts else ""


def classify(
    events: list[dict], memory: set[str] | None = None, cgroups: set[str] | None = None
) -> Verdict:
    """Every event lands in exactly one place; nothing is silently dropped.
    `memory`: the devices of the server's in-memory filesystems; `cgroups`: of its control
    groups' alone."""
    memory, cgroups = memory or set(), cgroups or set()
    verdict = Verdict()
    for event in events:
        who = f"{event['comm']} ({event['exe']}) {event['syscall']}"
        login_python = event["comm"] in _LOGIN_PYTHON
        if not login_python and (event["comm"].startswith("python") or "python" in event["exe"]):
            # The collector itself must write nothing at all.
            paths = [path for path, _, _ in event["paths"]] or ["-"]
            verdict.collector.extend(f"{who} {path}" for path in paths)
            continue
        targets = [
            path
            for path, kind, _ in event["paths"]
            if kind != "PARENT"  # only names the directory looked in
            and not (kind == "UNKNOWN" and event["syscall"].startswith("symlink"))  # link content
        ]
        facts = {path: info for path, _, info in event["paths"]}
        if not targets:
            if event["syscall"] in _SOCKET_CALLS:
                verdict.sockets.append(who)
            elif event["syscall"] in _FD_ATTRIBUTE_CALLS and event["exe"] == _SESSION_MANAGER:
                verdict.disclosed.append(
                    f"{who} (open file)  — session setup: permissions on its own runtime files"
                )
            elif (
                (event["exe"], event["syscall"]) in _LOGIN_ATTRIBUTE_CHANGES
                and _by_command(
                    _LOGIN_ATTRIBUTE_CHANGES[(event["exe"], event["syscall"])][1], event
                )
                and _sockets_only(event)
            ):
                why = _LOGIN_ATTRIBUTE_CHANGES[(event["exe"], event["syscall"])][0]
                verdict.disclosed.append(f"{who} (open file)  — session setup: {why}")
            elif event["exe"] in _OWN_FILE_WRITERS and event["syscall"] in _OWN_FILE_CALLS:
                verdict.disclosed.append(f"{who} (open file)  — {_OWN_FILE_WRITERS[event['exe']]}")
            else:
                verdict.unexpected.append(f"{who} (no path){_whose(event)}")
            continue
        if (
            event["exe"].startswith(_USER_GENERATORS)
            and event["syscall"].startswith("symlink")
            and all(_in_memory_relative(facts[path], memory) for path in targets)
        ):
            verdict.disclosed.extend(
                f"{who} {path}  — session setup: a user-unit generator's output (memory)"
                for path in targets
            )
            continue
        if (
            event["exe"] == _SESSION_MANAGER
            and event["syscall"] in ("unlinkat", "unlink", "rmdir")
            and all(
                _GENERATOR_OUTPUT.match(path) and _in_memory_relative(facts[path], memory)
                for path in targets
            )
        ):
            verdict.disclosed.extend(f"{who} {path}  — {REGENERATED}" for path in targets)
            continue
        # Its own control group's pressure files (memory, cpu, io), opened again by the open file
        # itself. systemd 262 did it through /proc/self/fd/9, which DISCLOSED has; 263 with an
        # empty name (O_EMPTYPATH), which leaves the device and the mode to tell by: the call's
        # only record, a file that was there, on the control groups' filesystem (Arch, 2026-12-26).
        # It may be opened for writing: DISCLOSED has any write under /sys/fs/cgroup already.
        if (
            event["exe"] == _SESSION_MANAGER
            and event["syscall"] == "openat"
            and [(kind, info["raw"]) for _, kind, info in event["paths"]] == [("NORMAL", "")]
            and str(event["paths"][0][2].get("mode")).startswith("0100")
            and str(event["paths"][0][2].get("dev")).lower() in cgroups
        ):
            verdict.disclosed.append(f"{who} (open file)  — {REOPENED}")
            continue
        placeholder = event["exe"] == _SESSION_MANAGER and event["syscall"] in _PLACEHOLDER_CALLS
        for path in targets:
            # A ".." could climb out of a disclosed prefix (/run/user/1000/../../etc):
            # never match those against the list.
            if (
                placeholder
                and path in _PLACEHOLDER_NAMES
                and _in_memory_relative(facts[path], memory)
            ):
                reason = PLACEHOLDERS
            elif ".." in path.split("/"):
                reason = None
            elif (
                not facts[path]["raw"].startswith("/")
                and not _in_memory(facts[path], memory)
                and (event["exe"], event.get("cwd")) not in _CWD_RELATIVE
            ):
                # A relative name through an unknown directory handle, on a
                # disk: where it really is can't be told, so it isn't excused.
                reason = None
            else:
                reason = next((why for pattern, why in DISCLOSED if pattern.search(path)), None)
            if reason:
                verdict.disclosed.append(f"{who} {path}  — {reason}")
            else:
                verdict.unexpected.append(f"{who} {path}{_whose(event)}")
    for name in ("collector", "unexpected", "disclosed", "sockets"):
        setattr(verdict, name, sorted(set(getattr(verdict, name))))
    return verdict


# Audit arch codes for the syscall tables `ausyscall` knows.
_ARCHES = {"c000003e": "x86_64", "40000003": "i386", "c00000b7": "aarch64"}


async def _syscall_names(conn) -> dict[tuple[str, str], str]:
    names = {}
    for code, arch in _ARCHES.items():
        dump = await conn.run(f"ausyscall {arch} --dump", timeout=60)
        for line in dump.stdout.splitlines():
            number, _, name = line.partition("\t")
            if number.isdigit() and name:
                names[(code, number)] = name.strip()
    return names


async def _create_server(api: Linode, *args, size: str = NANODE) -> dict:
    """Create a server even if this run is cancelled meanwhile: the API call
    can't be stopped once sent, so wait for its answer and delete what it
    made before letting the cancellation through."""
    creating = asyncio.ensure_future(asyncio.to_thread(api.create, *args, size=size))
    try:
        return await asyncio.shield(creating)
    except (TimeoutError, OSError, RuntimeError) as exc:
        # The answer was lost (a timeout, a 5xx), not necessarily the
        # request: if the server was made, it has this run's unique label.
        # A 4xx means it was refused: nothing was made.
        if not out_of_reach(exc):
            raise
        label = args[0]
        try:
            for _ in range(12):
                await asyncio.sleep(5)
                node = None
                with contextlib.suppress(OSError, RuntimeError):  # still out of reach: look again
                    node = await asyncio.to_thread(api.find, label)
                if node is not None:
                    print(f"create failed to answer, but {label} exists (id {node['id']})")
                    return node
        except asyncio.CancelledError:
            try:
                node = await asyncio.to_thread(api.find, label)
                if node is not None:
                    await asyncio.to_thread(api.delete, node["id"])
            except Exception as cleanup:  # the final sweep still runs
                print(f"cancelled: could not check for {label}: {cleanup}")
            raise
        raise
    except asyncio.CancelledError:
        try:
            node = await creating
        except Exception:
            raise  # nothing was created
        else:
            await asyncio.to_thread(api.delete, node["id"])
            print(f"cancelled: deleted {node['label']} just after creating it")
        raise


FIREWALL_MODULES = re.compile(
    r"(nf_|nft_|xt_|x_tables|ip6?t_|ip6?table_|ip6?_tables|ebt|arpt|ipt_)"
)


async def _kernel_modules(conn) -> set[str]:
    """The kernel's loaded modules, by name."""
    listed = await conn.run("cut -d' ' -f1 /proc/modules", check=True, timeout=60)
    return set(listed.stdout.split())


async def with_a_second_try(
    attempt, api: Linode, distro: str, region: str, keep: bool, work: Path, *more
):
    """One system's proof, and once more on a new server if an error broke it off: an internet
    connection lost for a few minutes takes every open one with it, and once cost a whole
    calibration. Any error counts, the tool's own too, so the reason is always said again at the
    end. Not tried again: a proof that ended without an error, whatever its result, and one that
    had already found something wrong, which a second try mustn't replace."""
    result = await attempt(api, distro, region, keep, work, *more)
    if not result.error or keep:
        return result
    print(f"{distro}: broke off: {one_line(result.error)}")
    if found := result.failures():
        print(f"{distro}: {NO_SECOND_TRY}, since it had already failed: {one_line(found[0])}")
        return result
    try:
        left = await when_reached(api.tagged)
    except Exception as exc:
        print(f"{distro}: {NO_SECOND_TRY}, since Linode can't be reached: {one_line(exc)}")
        return result
    print(f"{distro}: {SECOND_TRY}, since the first broke off: {one_line(result.error)}")
    for node in left:  # the first try's, when it couldn't be deleted either; else the last sweep
        if node["label"].startswith(run_label(distro)[:-4]):
            with contextlib.suppress(Exception):
                await asyncio.to_thread(api.delete, node["id"])
                print(f"{distro}: deleted {node['label']}, left by the first try")
    again = work / f"{distro}-again"
    again.mkdir()
    return await attempt(api, distro, region, keep, again, *more)


async def prove_all(attempt, args: argparse.Namespace, prefix: str, *more) -> list:
    """Each of these systems' proof, side by side. The results are written before the last sweep:
    an outage then mustn't lose them."""
    api = Linode(linode_token())
    await when_reached(sweep, api)
    try:
        with tempfile.TemporaryDirectory(prefix=prefix) as work:
            results = await asyncio.gather(
                *(
                    with_a_second_try(
                        attempt, api, distro, args.region, args.keep, Path(work), *more
                    )
                    for distro in args.distro
                )
            )
        if args.json:
            args.json.write_text(json.dumps([asdict(r) for r in results], default=str, indent=1))
    finally:
        if not args.keep:
            await sweep_up(api)
    return list(results)


async def prove(api: Linode, distro: str, region: str, keep: bool, work: Path) -> Result:
    result = Result(distro)
    root_key = asyncssh.generate_private_key("ssh-ed25519")
    scanner_key = asyncssh.generate_private_key("ssh-ed25519")
    scanner_key_file = work / f"{distro}-scanner"
    scanner_key.write_private_key(scanner_key_file)
    label = run_label(distro)
    try:
        node = await _create_server(
            api, label, IMAGES[distro], region, root_key.export_public_key().decode().strip(),
            size=SIZES.get(distro, NANODE),
        )  # fmt: skip
    except Exception as exc:  # this distribution fails; the others go on
        result.error = f"could not create the server: {type(exc).__name__}: {exc}"
        return result
    print(f"{distro}: created {label} (id {node['id']})")
    told = False  # its last state, already
    try:
        deadline = time.monotonic() + 600
        while node["status"] != "running":
            if time.monotonic() > deadline:
                raise TimeoutError("server did not start within 10 minutes")
            await asyncio.sleep(5)
            node = await asyncio.to_thread(api.get, node["id"])
        address = node["ipv4"][0]
        known = work / f"{distro}-known_hosts"
        root = Host(name=f"{distro}-root", address=address, user="root", sudo="root")
        await wait_for_ssh(root, known, deadline)
        print(f"{distro}: {address} is up")

        async with asyncssh.connect(
            address,
            username="root",
            client_keys=[root_key],
            known_hosts=str(known),
            agent_path=None,
            gss_host=None,
            config=None,
            keepalive_interval=15,  # so a connection that's gone is noticed, in two minutes
            keepalive_count_max=8,
        ) as conn:
            conn = Answering(conn)
            controller = (await conn.run("echo $SSH_CLIENT", check=True, timeout=60)).stdout
            controller = controller.split()[0]
            scanner_public = scanner_key.export_public_key().decode().strip()
            setup = setup_script(distro, controller, scanner_public)
            await set_up(conn, setup, distro, setup_timeout(distro))
            print(f"{distro}: scanner account and audit rules in place")

            home = work / f"{distro}-home"
            # The widest setting, so the proof covers every read the collector can make.
            config, _ = initialise(home, home_text="all", web_access_logs=True, exec_records="all")
            scanner = Host(
                name=distro,
                address=address,
                user="scanner",
                auth="key",
                key_path=str(scanner_key_file),
                sudo="nopasswd",
            )
            loaded_before = await _kernel_modules(conn)
            # Each login mounts a fresh in-memory runtime area, gone once
            # the session ends: sample the mount table throughout, so every
            # session's in-memory devices are known when the writes are judged.
            seen_mounts: list[str] = []

            async def sample_mounts() -> None:
                while True:
                    try:
                        sampled = await conn.run("cat /proc/self/mountinfo", timeout=60)
                        seen_mounts.append(sampled.stdout or "")
                    except TimeoutError:
                        pass  # slow: the next one may not be
                    except (OSError, asyncssh.Error):
                        return  # the connection is gone, and the proof's next command says so
                    await asyncio.sleep(1)

            sampler = asyncio.create_task(sample_mounts())
            # Twice: the mail key goes only to a host whose earlier
            # collection showed sudo doesn't log its input (plan 2.7), so
            # the second collection is the one that reads the mail logs.
            runs = []
            for _ in range(2):
                [outcome] = await collect_hosts(
                    home,
                    config,
                    [scanner],
                    known_hosts=known,
                    limits=Limits(overall_seconds=600, module_seconds=300, source_bytes=1 << 28),
                )
                runs.append(outcome)
                if outcome.status not in ("complete", "partial"):
                    # Now, while it's as the collection left it; the proof still judges the
                    # writes first, and says at its end that the collection was lost.
                    await last_state(distro, node, known, root_key)
                    told = True
            # A third, with sudo told to take rules from SSSD too (its
            # library installed, SSSD itself not running): the collector's
            # own `sudo -ll` look-up runs inside an audited collection, and
            # must find the directory not answering (plan 2.7b).
            await conn.run(DIRECTORY_SUDO, check=True, timeout=600)
            [third] = await collect_hosts(
                home,
                config,
                [scanner],
                known_hosts=known,
                limits=Limits(overall_seconds=600, module_seconds=300, source_bytes=1 << 28),
            )
            await asyncio.sleep(10)  # let local mail be delivered
            # Informational: what sudo mailed the administrators, if anything.
            subjects = await conn.run(
                "cat /var/mail/root /var/spool/mail/root 2>/dev/null | grep -a '^Subject:'"
                " | sort | uniq -c",
                timeout=60,
            )
            result.root_mail = subjects.stdout.strip().splitlines()[:10]
            # Mail queued in the scanner's session is disclosed only as
            # sudo's to the administrators: its messages must be there, and
            # say what sudo reported.
            bodies = await conn.run(
                "cat /var/mail/root /var/spool/mail/root 2>/dev/null"
                " | grep -a -A12 '^Subject: \\*\\*\\* SECURITY information'",
                timeout=60,
            )
            result.sudo_mail = bodies.stdout[:4000]
            result.status = outcome.status
            if outcome.error:
                result.error = outcome.error
            if runs[0].status != "complete":  # fails the proof: status must be "complete"
                result.status = f"first {runs[0].status}, second {outcome.status}"
            loaded_after = await _kernel_modules(conn)
            changed = sorted(
                [f"+{m}" for m in loaded_after - loaded_before]
                + [f"-{m}" for m in loaded_before - loaded_after]
            )
            # Only firewall modules could come from the collector's listing;
            # anything else (udev, the session) is reported, not failed.
            result.modules_changed = [m for m in changed if FIREWALL_MODULES.match(m[1:])]
            result.modules_other = [m for m in changed if m not in result.modules_changed]
            await asyncio.sleep(2)  # let auditd flush

            # --input-logs: without a terminal, ausearch would otherwise wait
            # to read audit records from stdin. --raw keeps every value intact.
            audit = await conn.run(
                "ausearch --input-logs -k cc-write --raw < /dev/null", timeout=120
            )
            if audit.exit_status not in (0, 1) or (
                audit.exit_status == 1 and "no matches" not in audit.stderr
            ):
                raise RuntimeError(f"ausearch failed ({audit.exit_status}): {audit.stderr.strip()}")
            syscalls = await _syscall_names(conn)
            events = parse_audit(audit.stdout, syscalls)
            if not events:
                # A login always causes some writes; none means no usable evidence.
                raise RuntimeError("the audit log holds no events for the scanner's session")
            sampler.cancel()
            mounts = await conn.run("cat /proc/self/mountinfo", check=True, timeout=60)
            memory = devices_of(mounts.stdout)
            for sample in seen_mounts:
                memory |= devices_of(sample)
            cgroups = devices_of(mounts.stdout, CONTROL_GROUPS)
            result.audit = classify(events, memory, cgroups)
            # After the collections, so nothing here is in their evidence.
            result.sudo_listing = await check_sudo_listing(conn)

        # Now, with the writes judged: reading on would find a lost collection's gaps, and they'd
        # pass for the collector's failures.
        for which, one in zip(("first", "second", "third"), (*runs, third), strict=True):
            if one.status not in ("complete", "partial"):
                raise RuntimeError(f"the {which} collection was {one.status}: {one.error}")

        bundle = home / "evidence" / distro / f"{outcome.bundle_id}.age"
        if bundle.exists():
            opened = open_bundle(bundle, load_identity(Path(config.identity_file)))
            opened.status()
            trailer = opened.summary.trailer or {}
            result.seconds = trailer.get("duration_seconds")
            # The collector reports its own peak memory (getrusage) in the trailer.
            result.peak_rss_kb = (trailer.get("resources") or {}).get("peak_rss_kb")
            result.sources = [
                f"{s['name']} ({s['bytes']:,} bytes, masked {s['masked'] or 'nothing'})"
                for s in opened.summary.sources
            ]
            # The setup planted home start-up files and home_text is "all":
            # their text must have been read, or the proof covers less than
            # it claims.
            result.home_text_files = sum(
                1
                for s in opened.summary.sources
                if s.get("module") == "startup" and s["name"].startswith(HOME_PATHS)
            )
            counts = opened.summary.records
            result.missing = [f"{m}.{n}" for m, n in EXPECTED_RECORDS if not counts.get(f"{m}.{n}")]
            with_sources = {s.get("module") for s in opened.summary.sources if s.get("bytes")}
            result.missing += [f"{m} (source)" for m in EXPECTED_SOURCES if m not in with_sources]
            # PHP-FPM, installed by the setup: its php.ini, comments left out (plan 4.4).
            if not any(str(s["name"]).endswith("php.ini") for s in opened.summary.sources):
                result.missing.append("php.ini (source)")
            # The site files the setup planted (plan 4.4c).
            names = {str(s["name"]) for s in opened.summary.sources}
            for site in ("/var/www/proof/.user.ini", "/var/www/proof/.htaccess"):
                if site not in names:
                    result.missing.append(f"{site} (source)")
            # In a thread: it downloads packages, and the other servers' connections go on.
            await with_packages_reached(
                distro,
                lambda: asyncio.to_thread(
                    check_parse,
                    result, home, outcome.bundle_id, Path(config.identity_file), scanner_key,
                ),
                lambda: (result.official or {}).get("offline"),
            )  # fmt: skip
            result.sudo_listing += check_directory_lookup(
                home, third.bundle_id, Path(config.identity_file)
            )
        audit = result.audit
        result.passed = (
            result.status == "complete"
            and audit is not None
            and not audit.collector
            and not audit.unexpected
            and result.home_text_files > 0
            and not result.missing
            and not result.snapshot
            and not result.checks_failed
            and not result.modules_changed
            and result.mail_events > 0
            and not result.sudo_listing
            and (not _queued_mail(audit) or "SECURITY information" in result.sudo_mail)
            and not result.mail_leaks
            # On Ubuntu, ufw (and Docker) put the rules through nft_compat:
            # that path must really have been exercised.
            and (
                not distro.startswith("ubuntu")
                or (
                    (result.firewall_loaded or {}).get("nft_compat") is True
                    and any(s.startswith("/usr/sbin/nft") for s in result.sources)
                )
            )
            # Both listings ran wherever nftables is loaded: neither is enough alone.
            and (
                not (result.firewall_loaded or {}).get("nf_tables")
                or (
                    any(s.startswith("/usr/sbin/nft list") for s in result.sources)
                    and any(s.startswith("/usr/sbin/nft -j") for s in result.sources)
                )
            )
        )
    except Exception as exc:  # report it; the server is still deleted below
        result.error = broke(distro, exc)
        if not told:
            await last_state(distro, node, work / f"{distro}-known_hosts", root_key)
    finally:
        if keep:
            print(
                f"{distro}: --keep: leaving {label} running (id {node['id']}); delete it yourself"
            )
        else:
            try:
                await asyncio.to_thread(api.delete, node["id"])
                print(f"{distro}: deleted {label}")
            except Exception as exc:  # the end-of-run sweep tries again
                print(f"{distro}: could not delete {label}: {exc}")
    return result


# Sections every server's snapshot must have, complete, when collected as root.
COMPLETE_SECTIONS = (
    "host",
    "accounts",
    "groups",
    "sudo_rules",
    "sudo_files",
    "authorized_keys",
    "sshd_config",
    "kernel_modules",
    "listeners",
    "privileged_files",
)


PROOF_WHITELIST = Path(__file__).resolve().parent / "proof-whitelist.yaml"


def proof_whitelist(home: Path, host: str):
    """The proofs' own whitelist (their setup, explained), installed as the
    host's whitelist file in the proof's home, as an operator would."""
    target = home / "whitelist" / "hosts" / f"{host}.yaml"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(PROOF_WHITELIST.read_text(encoding="utf-8"), encoding="utf-8")
    return whitelist_load(home, host, None)


COLLECTOR_FILE = Path(__file__).resolve().parents[2] / "checker" / "collector" / "collector.py"
DIRECTORY_SUDO = r"""
set -eu
if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libsss-sudo >/dev/null
elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q libsss_sudo >/dev/null
else
    pacman -S --noconfirm --needed sssd >/dev/null  # Arch's libsss_sudo
fi
nss=$(readlink -f /etc/nsswitch.conf)
sed -i '/^[[:space:]]*sudoers[[:space:]]*:/d' "$nss"
echo 'sudoers: files sss' >> "$nss"
"""


# Writes with no path, on a file the program itself opened: GRUB's
# boot-success flag (grubenv) and postdrop's queue file.
_OWN_FILE_WRITERS = {
    "/usr/sbin/grub2-set-bootflag": "RHEL session: GRUB's boot-success flag (disk)",
    "/usr/sbin/postdrop": "sudo's mail to the administrators, queued for local delivery (disk)",
    # Arch's: /usr/sbin is a link to /usr/bin, and the audit records name the real path.
    "/usr/bin/postdrop": "sudo's mail to the administrators, queued for local delivery (disk)",
}
_OWN_FILE_CALLS = {"ftruncate", "fchmod", "fchown", "fsync", "write"}
# Programs that work relative to a folder of their own (postdrop changes to
# Postfix's queue directory): their relative names are read against it.
_CWD_RELATIVE = {
    ("/usr/sbin/postdrop", "/var/spool/postfix"),
    ("/usr/bin/postdrop", "/var/spool/postfix"),  # Arch's
}


def _queued_mail(audit) -> bool:
    """Whether anything was queued for local mail in the scanner's session."""
    return any("/var/spool/postfix/maildrop/" in line for line in audit.disclosed)


class _LookupRecord:
    """A bundle walk keeping the sudoers module's sudo_input_logging record."""

    def __init__(self) -> None:
        self.data = None

    def record(self, record) -> None:
        if (record.module, record.name) == ("sudoers", "sudo_input_logging"):
            self.data = record.data

    def __getattr__(self, name):
        return lambda *args: None


def check_directory_lookup(home: Path, bundle_id: str, identity_file: Path) -> list[str]:
    """The third collection's: the look-up ran, found SSSD not answering and
    left the state unknown (no key), and its log line is the tool's own."""
    store = Store(database_file(home))
    identity = load_identity(identity_file)
    try:
        row = store.bundle(bundle_id)
        found = _LookupRecord()
        walk_bundle(Path(row["path"]), identity, found)
        parsed = parse_bundle(row, identity)
    finally:
        store.close()
    data = found.data or {}
    problems = []
    if data.get("state") != "unknown" or "responder" not in str(data.get("directory_lookup")):
        problems.append(f"directory look-up: {data}")
    if not data.get("lookup_command"):
        problems.append("the look-up didn't run")
    listings = [
        e
        for e in parsed.events
        if e.type == "sudo.command" and (e.fields.get("command") or "").split() == ["list"]
    ]
    if listings and not any(e.own_session for e in listings):
        problems.append(f"sudo's look-up line wasn't marked as the tool's own: {listings[:2]}")
    return problems


SUDO_LISTING = r"""
set -u
sudo -n -ll -U scanner > /root/cc-list-off 2>/root/cc-list-off.err; echo "off status $?"
echo 'Defaults:scanner log_input' > /etc/sudoers.d/zz-cc-proof-input
chmod 440 /etc/sudoers.d/zz-cc-proof-input
sudo -n -ll -U scanner > /root/cc-list-on 2>/root/cc-list-on.err; echo "on status $?"
echo 'Defaults!/usr/bin/python3 log_input' > /etc/sudoers.d/zz-cc-proof-input
sudo -n -ll -U scanner > /root/cc-list-cmnd 2>/root/cc-list-cmnd.err; echo "cmnd status $?"
echo 'scanner ALL=(root) NOPASSWD: LOG_INPUT: /usr/bin/true' > /etc/sudoers.d/zz-cc-proof-input
sudo -n -ll -U scanner > /root/cc-list-tag 2>/root/cc-list-tag.err; echo "tag status $?"
rm -f /etc/sudoers.d/zz-cc-proof-input
sleep 2
"""


def _collector_module():
    spec = importlib.util.spec_from_file_location("collector_for_proof", COLLECTOR_FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


async def check_sudo_listing(conn) -> list[str]:
    """The collector's reading of real `sudo -ll` output, and sudo's log
    line for such a lookup, on this distribution."""
    problems = []
    statuses = (await conn.run(SUDO_LISTING, check=True, timeout=120)).stdout
    version = (await conn.run("sudo --version | head -1", timeout=60)).stdout
    # sudo-rs (Ubuntu 26.04) has no input logging: it ignores log_input and
    # LOG_INPUT, so every listing must read "off".
    sudo_rs = "sudo-rs" in version
    if any(f"{n} status 0" not in statuses for n in ("off", "on", "cmnd", "tag")):
        problems.append(f"sudo -ll failed: {statuses.strip()}")
    collector = _collector_module()
    for name, expected in (("off", "off"), ("on", "on"), ("cmnd", "on"), ("tag", "on")):
        expected = "off" if sudo_rs else expected
        listing = (await conn.run(f"cat /root/cc-list-{name}", check=True, timeout=60)).stdout
        found = collector.sudo_list_logs_input(listing)
        if found != expected:
            problems.append(f"listing read as {found!r}, expected {expected!r}: {listing[:300]!r}")
    logged = await conn.run(
        "journalctl -q --no-pager -o cat _COMM=sudo | grep 'COMMAND=list' | tail -1", timeout=60
    )
    line = logged.stdout.strip()
    kind = classify_message("sudo", line)
    # Root's listing is seldom logged at all; a line, if there is one, must
    # be one the own-session marking recognises.
    if not line:
        pass
    elif kind is None or kind[0] != "sudo.command" or kind[1].get("user") != "root":
        problems.append(f"sudo's lookup line isn't parsed as root's sudo.command: {line!r}")
    elif (kind[1].get("command") or "").split() not in (["list"], ["list", "scanner"]):
        problems.append(f"sudo's lookup line names an unexpected command: {line!r}")
    return problems


class MailLeaks:
    """A bundle walk that looks for text that must never leave a server: the
    mail key, and the mailed address's local part (policy §7)."""

    def __init__(self, needles: list[str]) -> None:
        self.needles = [n.encode() for n in needles]
        self.found: list[str] = []

    def _look(self, where: str, data: bytes) -> None:
        for needle in self.needles:
            if needle.lower() in data.lower() and len(self.found) < 20:
                self.found.append(f"{needle.decode()[:12]}… in {where}")

    def manifest(self, manifest) -> None:
        self._look("the manifest", manifest.model_dump_json().encode())

    def record(self, record) -> None:
        self._look(f"record {record.module}.{record.name}", json.dumps(record.data).encode())

    def source_start(self, start) -> None:
        pass

    def line(self, start, line: bytes) -> None:
        self._look(f"source {start.name}", line)

    def source_end(self, start, end) -> None:
        pass

    def source_cut(self, start) -> None:
        pass

    def error(self, error) -> None:
        self._look("an error", error.message.encode())

    def trailer(self, trailer) -> None:
        pass


def check_parse(result: Result, home: Path, bundle_id: str, identity_file: Path, key) -> None:
    """Parse the bundle as the controller does and check its snapshot holds
    what the setup put on the server."""
    store = Store(database_file(home))
    identity = load_identity(identity_file)
    try:
        row = store.bundle(bundle_id)
        parsed = parse_bundle(row, identity)
        # This bundle (the clean one), not the host's latest: a later
        # collection may follow it (the directory look-up's).
        assessment = analyze(
            store,
            row["host"],
            identity,
            load_config(home).recipients,
            bundle_id=bundle_id,
            whitelist=proof_whitelist(home, row["host"]),
            verifier=verifier_for(load_config(home).verify, home),
        )
        result.official = official_summary(load_official(store, row, identity))
    finally:
        store.close()
    score = assessment.get("score") or {}
    result.probability, result.band = score.get("probability"), score.get("band")
    result.findings_by_band = {}
    for f in assessment["findings"]:
        if f.get("suppressed_by") or f["category"] != "compromise indicator":
            continue
        result.findings_by_band[f["band"]] = result.findings_by_band.get(f["band"], 0) + 1
    result.checks_failed = [
        f"{c['check']}: {c['status']}"
        for c in assessment["checks"]
        if c["status"].startswith("failed")
    ]
    result.findings = [
        f"{f['band']} {f['category']}: {f['title']} — {f['summary'][:120]}"
        for f in assessment["findings"]
        if f["band"] != "info" and not f.get("suppressed_by")
    ]
    result.events = len(parsed.events)
    result.mail_events = sum(1 for e in parsed.events if e.type.startswith("mail."))
    leaks = MailLeaks([mail_key(home), PROOF_MAIL_LOCAL, PROOF_WEB_SECRET, PROOF_SITE_SECRET])
    walk_bundle(Path(row["path"]), identity, leaks)
    result.mail_leaks = leaks.found
    if parsed.snapshot is not None:
        result.firewall_loaded = parsed.snapshot.live.get("firewall_loaded")
    result.own_events = parsed.summary.get("own_session") or 0
    result.own_login_found = parsed.summary.get("own_login_found")
    sections = parsed.snapshot.sections
    result.snapshot_incomplete = [
        f"{name}: {'; '.join(s.gaps[:2])}" for name, s in sections.items() if not s.complete
    ]
    problems = result.snapshot = []  # it may be parsed twice (`with_packages_reached`)
    # nftables read both ways, each key form present whenever the other is.
    live = parsed.snapshot.live
    if live.get("nft_json_unread"):
        problems.append(f"nft -j list ruleset wasn't read: {live['nft_json_unread']}")
    rule_keys = sections["firewall_rules"].items if "firewall_rules" in sections else {}
    as_text = any(k.startswith("nft: ") for k in rule_keys)
    as_json = any(k.startswith("nft-json: ") for k in rule_keys)
    if as_text != as_json:
        problems.append(f"nftables rules read one way only: text {as_text}, JSON {as_json}")
    if live.get("nft_odd_comments"):
        problems.append("an ordinary server's nftables rules read as holding an odd comment")
    for name in COMPLETE_SECTIONS:
        if name not in sections:
            problems.append(f"no {name} section")
        elif not sections[name].complete:
            problems.append(f"{name} incomplete: {'; '.join(sections[name].gaps[:2])}")
    if sections.get("accounts") and not {"root", "scanner"} <= set(sections["accounts"].items):
        problems.append("accounts lack root or scanner")
    rules = sections.get("sudo_rules")
    if rules and not any("scanner ALL=(root) NOPASSWD" in k for k in rules.items):
        problems.append("the scanner's sudoers rule is not among the sudo rules")
    fingerprint = key.get_fingerprint("sha256")
    keys = sections.get("authorized_keys")
    if keys and not any(
        i.get("account") == "scanner" and i.get("fingerprint") == fingerprint
        for i in keys.items.values()
    ):
        problems.append("the scanner's key is not among the authorized keys")
    if sections.get("sshd_config") is not None and not sections["sshd_config"].items:
        problems.append("no sshd settings")
    listeners = sections.get("listeners")
    if listeners and not any(":22 " in k + " " for k in listeners.items):
        problems.append("nothing listening on port 22")


def _count_reasons(lines: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for line in lines:
        reason = line.rsplit("  — ", 1)[-1]
        counts[reason] = counts.get(reason, 0) + 1
    return counts


def report(results: list[Result]) -> bool:
    print()
    for r in results:
        print(
            f"=== {r.distro}: {'PASS' if r.passed else 'FAIL'}  (bundle status: {r.status or '-'})"
        )
        if r.error:
            print(f"  error: {r.error}")
        if r.seconds is not None:
            print(f"  collector ran {r.seconds} s, peak memory {r.peak_rss_kb or '?'} KB")
            print(f"  home start-up files read as text (home_text=all): {r.home_text_files}")
            if not r.home_text_files:
                print("  FAIL: no home start-up text was read, so those reads went unproven")
            for what in r.missing:
                print(f"  FAIL: no {what} collected, so that read went unproven")
            print(f"  mail events parsed: {r.mail_events}")
            if not r.mail_events:
                print("  FAIL: no mail event parsed, so the mail log reads went unproven")
            for subject in r.root_mail:
                print(f"  mail to root during the run: {subject}")
            if r.audit is not None and _queued_mail(r.audit):
                if "SECURITY information" in r.sudo_mail:
                    print("  sudo's mail to root (what queued mail in the session was):")
                    for line in r.sudo_mail.splitlines()[:20]:
                        print(f"    {line}")
                else:
                    print(
                        "  FAIL: mail was queued in the scanner's session, and none of it is sudo's"
                    )
            for problem in r.sudo_listing:
                print(f"  FAIL: sudo listing: {problem}")
            for leak in r.mail_leaks:
                print(f"  FAIL: left the server unmasked: {leak}")
            print(
                f"  parsed: {r.events} events, {r.own_events} from this tool's own session;"
                f" own login recognised: {r.own_login_found}"
                + (
                    " (NAT on the way changes the source port)"
                    if r.own_login_found is False
                    else ""
                )
            )
            for problem in r.snapshot:
                print(f"  FAIL: snapshot: {problem}")
            for gap in r.snapshot_incomplete:
                print(f"  snapshot section incomplete: {gap}")
            for failed in r.checks_failed:
                print(f"  FAIL: check {failed}")
            print(f"  firewall loaded (so its rules were listed): {r.firewall_loaded}")
            if r.distro.startswith("ubuntu") and not (r.firewall_loaded or {}).get("nft_compat"):
                print(
                    "  FAIL: ufw/Docker rules weren't in place, so the nft_compat path"
                    " went unproven"
                )
            if r.modules_changed:
                print(f"  FAIL: firewall modules changed during collection: {r.modules_changed}")
            else:
                print("  firewall modules unchanged by the collection")
            if r.modules_other:
                print(f"  other modules changed meanwhile (not the collector's): {r.modules_other}")
            print(f"  login files against the signed packages: {r.official}")
            print(f"  findings on a fresh server (false alarms to tune): {len(r.findings)}")
            for finding in r.findings:
                print(f"    {finding}")
        for source in r.sources:
            print(f"  collected {source}")
        audit = r.audit
        if audit is None:
            continue
        if audit.collector:
            for line in audit.collector:
                print(f"  COLLECTOR WROTE: {line}")
        else:
            print("  the collector wrote nothing")
        for line in audit.unexpected:
            print(f"  UNEXPECTED write: {line}")
        print(f"  {len(audit.disclosed)} disclosed login/session writes:")
        for reason, count in _count_reasons(audit.disclosed).items():
            print(f"    {count:4} × {reason}")
        if audit.sockets:
            print(f"  ({len(audit.sockets)} socket calls by login machinery, not file writes)")
    return all(r.passed for r in results)


def _cancel_on_sigterm() -> None:
    """Treat SIGTERM, and a closed terminal, like Ctrl-C: cancel the running task, so every
    cleanup (deleting servers, finishing a creation already sent) runs before the event loop
    stops."""
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGHUP):
        loop.add_signal_handler(sig, asyncio.current_task().cancel)


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--distro", nargs="+", default=["ubuntu24.04", "rocky9"], choices=[*IMAGES, "all"]
    )
    parser.add_argument("--region", default="us-sea")
    parser.add_argument("--keep", action="store_true", help="don't delete the servers")
    parser.add_argument("--json", type=Path, help="also write the results here (calibrate.py)")
    args = parser.parse_args()
    if "all" in args.distro:
        args.distro = list(IMAGES)  # the whole matrix Linode offers (no RHEL there)
    _cancel_on_sigterm()

    return 0 if report(await prove_all(prove, args, "cc-proof-")) else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)  # progress shows up as it happens
    raise SystemExit(asyncio.run(main()))
