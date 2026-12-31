"""Proof of the install script on real, new servers (installation plan, I.2).

Builds a release of this commit as version 9.9.9, signed by a throwaway key that a copy of the
installer is told to trust, and installs it from a folder on a new Linode per system. It proves the
refusals first, then the install, then that what it set up survives a reboot. Every server is
deleted, and leftovers are swept up next time.

The `public-local` and `public-web` routes instead install the PUBLISHED release from GitHub, as
the install page's pasted line does (--public-version and --installer-sha256 from `release.py
verify`), and ignore the release built here.

Run by hand, not in CI: it spends money (a Nanode is $0.0075 an hour) and needs a Linode API token.
It works from what's committed, so commit first.

    LINODE_TOKEN=... python tests/integration/install_proof.py [--distro ubuntu24.04 rocky9 | all]
        [--route local web update linode-form]
    LINODE_TOKEN=... python tests/integration/install_proof.py --route public-local public-web \\
        --public-version 0.1.0 --installer-sha256 HASH
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shlex
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).parent))
import readonly_proof as proof  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent.parent
VERSION = "9.9.9"
SYSTEMS = ["ubuntu24.04", "ubuntu26.04", "rocky9", "rocky10"]
ACCOUNT = "compromise-checker"
UNIT = "compromise-checker-web.service"
PROGRAM = "/opt/compromise-checker"
HOME = "/var/lib/compromise-checker"
DATA = f"{HOME}/data"
LINK = "/usr/local/sbin/compromise-checker-link"
STATUS = "compromise-checker-status"
_LINK_LINE = re.compile(r"http://127\.0\.0\.1:8088/s/\S+")


class ProofKey:
    """A throwaway release key: the releases built for a run trust it instead of NouriLoop's."""

    def __init__(self) -> None:
        self.secret = Ed25519PrivateKey.generate()
        self.key_id = os.urandom(8)
        public = self.secret.public_key().public_bytes_raw()
        self.line = base64.b64encode(b"Ed" + self.key_id + public).decode()


def build_release(
    work: Path, version: str = VERSION, key: ProofKey | None = None, broken: bool = False
) -> Path:
    """A release as `scripts/release.py` builds one, of a copy of this commit at a final version.
    With `key`, the tool inside trusts that key for releases, so an update signed with it is
    accepted. `broken` makes a release whose web interface stops at once, to see it rolled back."""
    clone = work / f"clone-{version}"
    subprocess.run(["git", "clone", "-q", str(ROOT), str(clone)], check=True)  # noqa: S603, S607
    head = subprocess.run(  # noqa: S603
        ["git", "rev-parse", "HEAD"],  # noqa: S607
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    subprocess.run(["git", "checkout", "-q", head], cwd=clone, check=True)  # noqa: S603, S607
    for name in ("checker/__init__.py", "checker/collector/collector.py"):
        path = clone / name
        text = path.read_text(encoding="utf-8")
        text, changed = re.subn(
            r'^(__version__|COLLECTOR_VERSION) = "[^"]+"$',
            rf'\1 = "{version}"',
            text,
            flags=re.M,
        )
        assert changed == 1, "each file names its version once"
        path.write_text(text, "utf-8")
    if key is not None:
        path = clone / "checker" / "releases.py"
        text, changed = re.subn(
            r'RELEASE_KEYS: tuple\[str, \.\.\.\] = \("[^"]+",\)',
            f'RELEASE_KEYS: tuple[str, ...] = ("{key.line}",)',
            path.read_text(encoding="utf-8"),
        )
        assert changed == 1, "the tool's release key has its one place"
        path.write_text(text, encoding="utf-8")
    if broken:
        path = clone / "checker" / "web" / "app.py"
        path.write_text(
            'import sys\nsys.exit("broken on purpose, for the proof")\n'
            + path.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
    subprocess.run(  # noqa: S603
        ["git", "-c", "user.name=proof", "-c", "user.email=proof@example.test"]  # noqa: S607
        + ["commit", "-qam", "proof version"],
        cwd=clone,
        check=True,
    )
    subprocess.run(  # noqa: S603
        [sys.executable, "scripts/release.py", "build", "--prerelease", "--trial"],
        cwd=clone,
        check=True,
    )
    return clone / "dist" / f"trial-{version}"


def sign_release(directory: Path, key: ProofKey | None = None) -> None:
    """Trust a throwaway key instead, and sign with it, as minisign signs."""
    key = key or ProofKey()
    secret, key_id, line = key.secret, key.key_id, key.line
    installer = directory / "install.py"
    text = installer.read_text(encoding="utf-8")
    text, changed = re.subn(r'RELEASE_KEY = "[^"]+"', f'RELEASE_KEY = "{line}"', text)
    assert changed == 1
    installer.write_text(text, encoding="utf-8")
    manifest = json.loads((directory / "release.json").read_text(encoding="utf-8"))
    manifest["schema"] = 1
    for name in manifest["files"]:
        data = (directory / name).read_bytes()
        manifest["files"][name] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    data = (json.dumps(manifest, indent=2) + "\n").encode()
    (directory / "release.json").write_bytes(data)
    comment = b"Compromise Checker proof"
    signature = secret.sign(hashlib.blake2b(data, digest_size=64).digest())
    whole = secret.sign(signature + comment)
    (directory / "release.json.minisig").write_bytes(
        b"untrusted comment: proof\n"
        + base64.b64encode(b"ED" + key_id + signature)
        + b"\ntrusted comment: "
        + comment
        + b"\n"
        + base64.b64encode(whole)
        + b"\n"
    )


class Node:
    """Its commands share one SSH connection, so the limit the installer can put on new ones
    doesn't hold the proof up."""

    def __init__(self, address: str, key: Path, known: Path, user: str = "root") -> None:
        self.address = address
        self.user = user
        self.key, self.known = key, known
        # One master connection per machine and user: two machines proved from one folder would
        # otherwise share a socket, and commands for the second would run on the first.
        self.master = key.parent / f"m-{user}-{address.replace(':', '_')}"
        self.options = [
            "-F",
            "/dev/null",
            "-i",
            str(key),
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"UserKnownHostsFile={known}",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "ControlMaster=auto",
            "-o",
            f"ControlPath={self.master}",
            "-o",
            "ControlPersist=900",
            "-o",
            "ServerAliveInterval=5",  # a connection lost to a reboot is given up on quickly
            "-o",
            "ServerAliveCountMax=3",
        ]

    def close(self) -> None:
        subprocess.run(  # noqa: S603
            ["ssh", *self.options, "-O", "exit", f"{self.user}@{self.address}"],  # noqa: S607
            capture_output=True,
            timeout=30,
            check=False,
        )

    def fresh_login(self, user: str, *more: str) -> subprocess.CompletedProcess:
        """A new connection, not the shared one, as `user`."""
        return subprocess.run(  # noqa: S603
            [  # noqa: S607
                "ssh",
                "-F",
                "/dev/null",
                "-i",
                str(self.key),
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                f"UserKnownHostsFile={self.known}",
                "-o",
                "ConnectTimeout=10",
                "-o",
                "ControlMaster=no",
                "-o",
                "ControlPath=none",
                *more,
                f"{user}@{self.address}",
                "true",
            ],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=60,
            check=False,
        )

    def run(
        self, command: str, timeout: int = 900, input: str | None = None
    ) -> subprocess.CompletedProcess:
        """`input`: text for the command's standard input (none by default)."""
        return subprocess.run(  # noqa: S603
            ["ssh", *self.options, f"{self.user}@{self.address}", command],  # noqa: S607
            capture_output=True,
            text=True,
            **({"stdin": subprocess.DEVNULL} if input is None else {"input": input}),
            timeout=timeout,
            check=False,
        )

    def out(self, command: str) -> str:
        return self.run(command).stdout.strip()

    def copy(self, source: Path, target: str) -> None:
        subprocess.run(  # noqa: S603
            ["scp", *self.options, "-q", "-r", str(source), f"{self.user}@{self.address}:{target}"],  # noqa: S607
            check=True,
            timeout=300,
        )

    def wait(self, seconds: int = 300) -> None:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                if self.run("true", timeout=20).returncode == 0:
                    return
            except subprocess.TimeoutExpired:
                pass
            time.sleep(5)
        raise RuntimeError(f"{self.address} never answered")


STATUS_FILE = "/var/lib/compromise-checker-status/machine.json"
LIMITED_WORDS = "makes an address that opens SSH connections quickly"


def penalties_said(said: str) -> bool:
    """Whether the installer found SSH's own blocking, which some older SSH has had added."""
    return "already holds off an address" in said or "now holds off an address" in said


def passwords_refused(refused: subprocess.CompletedProcess) -> bool:
    """SSH lists the ways it would take: none of them a password. Rocky's lists gssapi too."""
    found = re.search(r"Permission denied \(([^)]*)\)", refused.stderr)
    ways = set(found.group(1).split(",")) if found else {"password"}
    return refused.returncode != 0 and not ways & {"password", "keyboard-interactive"}


LOCKDOWN = " --ssh-passwords-off --root-login-off --block-login-failures"


def port_answers(address: str, port: int, seconds: float = 5) -> bool:
    """From this machine, which plays someone elsewhere on the internet."""
    try:
        with socket.create_connection((address, port), timeout=seconds):
            return True
    except OSError:
        return False


def connections_let_in(address: str, tries: int = 12) -> int:
    """New SSH connections opened one after another, each closed at once."""
    return sum(port_answers(address, 22, 3) for _ in range(tries))


def machine_status(node: "Node") -> dict:
    try:
        return json.loads(node.out(f"cat {STATUS_FILE}"))
    except ValueError:
        return {}


UPDATES_WENT_WELL = "inactive success 0"


def run_updates(node, patience: float = 1500, pause: float = 5) -> str:
    """How the update service ended: its state, result and exit status. Asked for rather than
    waited for with `systemctl start`: an update of D-Bus or systemd cuts that wait off, though
    the updates go on (2026-12-27, Rocky 9 and 10)."""
    unit = "dnf-automatic-install.service"
    names = ("InvocationID", "ActiveState", "Result", "ExecMainStatus")

    def ask() -> dict[str, str]:
        """Empty for a lost answer. `Job`: a start still waiting its turn, none if left out."""
        command = f"systemctl show {' '.join(f'-p {name}' for name in (*names, 'Job'))} {unit}"
        try:
            shown = node.run(command, timeout=60)
        except subprocess.TimeoutExpired:
            return {}
        found = dict(line.split("=", 1) for line in shown.stdout.splitlines() if "=" in line)
        return found if shown.returncode == 0 and set(names) <= set(found) else {}

    before = ask()
    if not before:
        return "its state before the start couldn't be read"
    # The timer's own run, already going: the start joins it, and it's the one to follow.
    joined = before["ActiveState"] in ("activating", "active")
    try:
        started = node.run(f"systemctl start --no-block {unit}", timeout=60)
    except subprocess.TimeoutExpired:
        return "didn't start: no answer in time"
    if started.returncode:
        return f"didn't start: {started.stderr.strip()}"
    deadline = time.monotonic() + patience
    ended = "no answer"
    while time.monotonic() < deadline:
        now = ask()
        # This run, not an earlier one's result.
        if (
            now
            and now["InvocationID"]
            and (joined or now["InvocationID"] != before["InvocationID"])
        ):
            ended = " ".join(now[name] for name in names[1:])
            waiting = now.get("Job", "") not in ("", "0")  # the timer's run ended before ours began
            if now["ActiveState"] in ("inactive", "failed") and not waiting:
                return ended
        time.sleep(pause)
    return f"still going after {patience:.0f} seconds: {ended}"


def prove_lockdown(node: "Node", checks, distro: str, said: str) -> None:
    """Right after an install asked for all three SSH changes, from a root key login only."""
    ubuntu = distro.startswith("ubuntu")
    checks("it says it's setting up the firewall", "Setting up the firewall" in said, said)
    if ubuntu:
        status = node.out("ufw status")
        rules = [line.split()[0] for line in status.splitlines()[4:] if line.strip()]
        checks(
            "ufw is on, letting in SSH alone",
            "Status: active" in status and set(rules) == {"22/tcp"},
            status,
        )
        if not penalties_said(said):
            checks("ufw limits SSH connections", "LIMIT" in status, status)
    else:
        services = set(node.out("firewall-cmd --list-services").split())
        ports = node.out("firewall-cmd --list-ports")
        checks(
            "firewalld is on, letting in SSH alone",
            services == {"ssh", "dhcpv6-client"} and not ports,
            f"{services} {ports}",
        )
        checks(
            "it comes back after a reboot", node.out("systemctl is-enabled firewalld") == "enabled"
        )
    for port in (111, 9090):
        checks(f"port {port} can't be reached from outside", not port_answers(node.address, port))
    # Updates
    if ubuntu:
        dump = node.out(
            "apt-config dump | grep -E '^APT::Periodic::(Unattended-Upgrade|Update-Package-Lists) '"
        )
        checks("security updates install by themselves", dump.count('"1";') == 2, dump)
        timers = node.out("systemctl is-enabled apt-daily.timer apt-daily-upgrade.timer")
        checks("their timers are on", timers.split() == ["enabled", "enabled"], timers)
        dry = node.run(
            "unattended-upgrade --dry-run > /root/uu.log 2>&1; code=$?; tail -5 /root/uu.log;"
            " exit $code",
            timeout=900,
        )
        checks("unattended-upgrade runs", dry.returncode == 0, dry.stdout + dry.stderr)
        reboot = node.out("apt-config dump Unattended-Upgrade::Automatic-Reboot")
        checks("and never restarts the machine", '"true"' not in reboot, reboot)
    else:
        checks(
            "security updates install by themselves",
            node.out("systemctl is-enabled dnf-automatic-install.timer") == "enabled",
        )
        ended = run_updates(node)
        checks(
            "and the update service runs, from its own settings",
            ended == UPDATES_WENT_WELL
            and "automatic-compromise-checker.conf"
            in node.out("systemctl cat dnf-automatic-install.service"),
            f"{ended}\n" + node.out("journalctl -u dnf-automatic-install -n 20 --no-pager"),
        )
    # The three changes: root's key login allows passwords off, and nothing allows root off.
    shown = node.out(
        "sshd -T | grep -iE '^(passwordauthentication|kbdinteractiveauthentication"
        "|permitrootlogin|persourcepenalties) '"
    ).lower()
    checks(
        "SSH no longer accepts passwords",
        "passwordauthentication no" in shown and "kbdinteractiveauthentication no" in shown,
        shown,
    )
    refused = node.fresh_login(
        "root",
        "-o",
        "PubkeyAuthentication=no",
        "-o",
        "PreferredAuthentications=password,keyboard-interactive",
    )
    checks("a password login isn't even offered", passwords_refused(refused), refused.stderr)
    checks(
        "root login stayed on, with nobody else to log in as",
        "Root login over SSH stays on" in said and "permitrootlogin no" not in shown,
        said,
    )
    checks("a key login still works", node.fresh_login("root").returncode == 0)
    if penalties_said(said):
        checks(
            "SSH's own blocking is on",
            "persourcepenalties" in shown and "persourcepenalties no" not in shown,
            shown,
        )
    else:
        checks("it says addresses are limited", LIMITED_WORDS in said, said)
    notes = machine_status(node)
    checks("the page is told SSH refuses passwords", notes.get("ssh_passwords") is False, notes)
    checks("and whether a restart is waiting", isinstance(notes.get("restart_needed"), bool), notes)
    found = denials(node)
    checks("SELinux refused nothing in the lockdown", not found, found)


INSTALLER = (
    "import importlib.util, subprocess\n"
    "s = importlib.util.spec_from_file_location('installer', '/root/release/install.py')\n"
    "m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
)


def prove_limit(node: "Node", checks, distro: str, said: str) -> None:
    """Last but one, since it holds this machine's address up for a minute. ufw's limit where the
    install set it; on Rocky, the nftables table too, through the installer's own step, since no
    system here goes without SSH's own blocking and without a ufw of the installer's."""
    if distro.startswith("rocky"):
        done = node.run(f"python3 -I - <<'EOF'\n{INSTALLER}m._limit_ssh_in_nftables(('22',))\nEOF")
        table = node.out("nft list table inet compromise_checker_ssh")
        checks(
            "the nftables limit loads",
            "recent4" in table and "dport 22" in table,
            done.stdout + done.stderr + table,
        )
        node.run("systemctl restart firewalld")
        table = node.out("nft list table inet compromise_checker_ssh")
        checks("and survives firewalld restarting", "recent4" in table, table)
        found = denials(node)
        checks("SELinux refused nothing in the limit", not found, found)
    elif LIMITED_WORDS not in said:
        return
    let_in = connections_let_in(node.address)
    checks("an address opening SSH connections fast is held off", let_in < 12, let_in)
    time.sleep(70)
    checks("and let in again after a minute", node.fresh_login("root").returncode == 0)


def prove_root_off(node: "Node", checks, distro: str) -> None:
    """With another administrator who has logged in with a key, root login can go: the installer's
    own steps, run again as a later run would, keep passwords off too."""
    group = "sudo" if distro.startswith("ubuntu") else "wheel"
    node.run(
        f"useradd -m -G {group} -s /bin/bash proofops && install -d -m 700 -o proofops"
        " -g proofops ~proofops/.ssh && install -m 600 -o proofops -g proofops"
        " /root/.ssh/authorized_keys ~proofops/.ssh/authorized_keys"
        " && echo 'proofops ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/proofops"
    )
    checks(
        "another administrator can log in with a key", node.fresh_login("proofops").returncode == 0
    )
    script = INSTALLER + (
        "ss = subprocess.run(['ss', '-Hltnp'], capture_output=True, text=True).stdout\n"
        "state = m.ssh_state(ss)\n"
        "kind = m.blocking_kind(state, m.running_firewall() or 'ufw')\n"
        "wanted = m.Choices(True, True, False)\n"
        "m.apply_lockdown(m.choose_lockdown(state, 'ufw', None, wanted), kind)\n"
    )
    done = node.run(f"python3 -I - <<'EOF'\n{script}EOF")
    checks(
        "root login is turned off",
        "no longer lets anyone log in as root" in done.stdout,
        done.stdout + done.stderr,
    )
    checks("a new root login is refused", node.fresh_login("root").returncode != 0)
    checks("the other administrator still gets in", node.fresh_login("proofops").returncode == 0)
    shown = node.out("sshd -T | grep -iE '^passwordauthentication '").lower()
    checks("and passwords are still off", shown == "passwordauthentication no", shown)
    checks("the open session is still open", node.run("true").returncode == 0)


def status_of(node: Node, url: str) -> str:
    return node.out(f"curl -s -o /dev/null -w '%{{http_code}}' '{url}'")


PLANTED = "/root/planted-code-ran"
PLANT = (
    f"mkdir -p /root/plant; for name in venv ensurepip json base64 re subprocess; do"
    f" echo \"open('{PLANTED}', 'w').close()\" | tee /root/plant/$name.py"
    f" > /root/release/$name.py; done"
)


def untouched(node: Node) -> bool:
    return node.out(f"id {ACCOUNT} 2>/dev/null; ls -d {PROGRAM} {HOME} 2>/dev/null") == ""


def user_systemctl(uid: str, words: str) -> str:
    return f"runuser -u {ACCOUNT} -- env XDG_RUNTIME_DIR=/run/user/{uid} systemctl --user {words}"


def denials(node: Node) -> str:
    """What SELinux refused the tool, if it's enforcing."""
    if node.out("getenforce 2>/dev/null") != "Enforcing":
        return ""
    return node.out(
        "grep -E 'avc: +denied' /var/log/audit/audit.log 2>/dev/null"
        " | grep -E 'compromise|gunicorn|checker|python|systemd-user|user@|httpd' | tail -5"
    )


def local(*words: str) -> subprocess.CompletedProcess:
    """A command from this machine, which plays someone elsewhere on the internet."""
    return subprocess.run(  # noqa: S603
        list(words), capture_output=True, text=True, timeout=120, check=False
    )


def served_certificate_issuer(name: str) -> str:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if context.minimum_version < ssl.TLSVersion.TLSv1_2:  # a stricter system setting stays
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((name, 443), timeout=20) as raw:
        with context.wrap_socket(raw, server_hostname=name) as tls:
            der = tls.getpeercert(binary_form=True)
    return x509.load_der_x509_certificate(der).issuer.rfc4514_string()


def prove_web(node: "Node", checks, distro: str) -> None:
    """The web address route, from a name that leads to the new server, with Let's Encrypt's
    test certificates. This machine plays someone using it from elsewhere."""
    address = node.address
    name = f"{address.replace('.', '-')}.sslip.io"
    laptop = node.out("echo ${SSH_CLIENT%% *}")
    install = "cd /root/release && umask 077 && sudo python3 -I install.py --from /root/release"
    limited = distro in ("ubuntu24.04", "rocky9")  # the others prove a run with no limit
    allow = f" --allow '{laptop}'" if limited else ""

    done = node.run(f"{install} --web-address 203-0-113-9.sslip.io --test-certificates")
    checks(
        "a name pointing elsewhere is refused, with nothing changed",
        done.returncode == 1 and "points to 203.0.113.9" in done.stderr and untouched(node),
        done.stdout + done.stderr,
    )
    done = node.run(
        f"{install} --web-address nowhere-{os.urandom(4).hex()}.invalid --test-certificates"
        " --dns-wait-minutes 0.2"
    )
    checks(
        "a name that doesn't exist yet is waited for, then refused, with nothing changed",
        done.returncode == 1
        and "A record: nowhere-" in done.stdout
        and "still doesn't point anywhere" in done.stderr
        and untouched(node),
        done.stdout + done.stderr,
    )

    started = time.monotonic()
    done = node.run(f"{install} --web-address {name} --test-certificates{allow}", timeout=1500)
    print(f"[{distro}] install took {round(time.monotonic() - started)}s")
    checks("it installs with a web address", done.returncode == 0, done.stdout + done.stderr)
    certified = (
        f"installed at https://{name}" in done.stdout and "hasn't given it" not in done.stdout
    )
    checks("and gets its certificate", certified, done.stdout)
    if not certified:
        print(
            node.out(
                "grep -hiE 'md|acme|challenge' /var/log/apache2/error.log /var/log/httpd/error_log"
                " 2>/dev/null | tail -n 30"
            )
        )
    links = re.findall(rf"https://{re.escape(name)}/s/\S+", done.stdout)
    checks("it hands over a link to the web address", len(links) == 1, done.stdout)
    if done.returncode or not links:
        print(node.out("journalctl -u compromise-checker-web -u apache2 -u httpd -n 80 --no-pager"))
        print(
            node.out("tail -n 60 /var/log/apache2/error.log /var/log/httpd/error_log 2>/dev/null")
        )
        return
    try:
        issuer = served_certificate_issuer(name)
    except OSError as exc:
        issuer = str(exc)
    checks("the certificate is Let's Encrypt's test one", "STAGING" in issuer, issuer)
    if distro.startswith("ubuntu"):
        status = node.out("ufw status")
        rules = {line.split()[0] for line in status.splitlines()[4:] if line.strip()}
        allowed = rules == {"22/tcp", "80/tcp", "443/tcp"}
    else:
        rules = set(node.out("firewall-cmd --list-services").split())
        allowed = rules == {"ssh", "dhcpv6-client", "http", "https"}
    checks("the firewall lets in SSH and the web address's ports, and no more", allowed, rules)
    notes = machine_status(node)
    checks("asked nothing about SSH, passwords stay on", notes.get("ssh_passwords") is True, notes)
    status = local(
        "curl", "-k", "-s", "-o", "/dev/null", "-w", "%{http_code}", f"https://{name}/login"
    )
    checks("the sign-in page answers from elsewhere", status.stdout == "200", status.stdout)
    version = local(
        "curl",
        "-k",
        "--http2",
        "-s",
        "-o",
        "/dev/null",
        "-w",
        "%{http_version}",
        f"https://{name}/login",
    )
    checks("HTTP/2 is off", version.stdout == "1.1", version.stdout)
    plain = local(
        "curl",
        "-s",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code} %{redirect_url}",
        f"http://{name}/login",
    )
    checks(
        "plain http only redirects to https",
        plain.stdout == f"301 https://{name}/login",
        plain.stdout,
    )
    direct = local(
        "curl",
        "-s",
        "-m",
        "10",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        f"http://{address}:8088/login",
    )
    checks(
        "the tool itself can't be reached from elsewhere",
        direct.stdout in ("000", ""),
        direct.stdout,
    )
    secretless = status_of_with(node, "http://127.0.0.1:8088/login", f"-H 'Host: {name}'")
    checks(
        "on the machine, nothing gets past without Apache's secret", secretless == "403", secretless
    )
    outside = node.out(f"curl -k -s -o /dev/null -w '%{{http_code}}' https://{name}/login")
    if limited:
        checks("an address outside the limit is turned away", outside == "403", outside)
    else:
        checks("with no limit, any address gets in", outside == "200", outside)
    secret = node.out("cat /var/lib/compromise-checker/data/keys/web-proxy-secret.txt")
    traced = local(
        "curl",
        "-k",
        "-s",
        "-X",
        "TRACE",
        "-H",
        "Max-Forwards: 0",
        "-w",
        "\n%{http_code}",
        f"https://{name}/login",
    ).stdout
    checks(
        "TRACE gets nothing back, least of all the secret",
        len(secret) >= 32 and secret not in traced and not traced.endswith("200"),
        traced[-200:],
    )
    other = local(
        "curl",
        "-k",
        "-s",
        "-w",
        "\n%{http_code}",
        "-H",
        "Host: other.invalid",
        f"https://{name}/login",
    ).stdout
    checks(
        "a request for another name doesn't reach the tool",
        not other.endswith("200") and 'name="password"' not in other,
        other[-200:],
    )
    checks(
        "Apache's settings, which hold the secret, are private",
        node.out(
            "stat -c '%a %U' /etc/apache2/sites-available/compromise-checker.conf"
            " /etc/httpd/conf.d/compromise-checker.conf 2>/dev/null"
        )
        == "600 root",
    )
    checks(
        "the hourly reload is set",
        node.out("systemctl is-enabled compromise-checker-certificate-reload.timer") == "enabled",
    )
    if distro.startswith("rocky"):
        labelled = node.out("semanage port -l | grep -E '^http_port_t'")
        checks("SELinux lets Apache reach the tool's port", "8088" in labelled, labelled)
        switches = node.out(
            "getsebool httpd_graceful_shutdown httpd_can_network_relay httpd_can_network_connect"
        )
        checks(
            "and only through the narrowest switch",
            "httpd_graceful_shutdown --> on" in switches
            and "httpd_can_network_relay --> off" in switches
            and "httpd_can_network_connect --> off" in switches,
            switches,
        )

    # --- Someone elsewhere makes the first account and signs in, through Apache -----------------
    jar = Path(tempfile.mkdtemp()) / "jar"
    password = "proof-password-" + os.urandom(8).hex()

    def token(url: str) -> str:
        page = local("curl", "-k", "-s", "-c", str(jar), "-b", str(jar), url).stdout
        found = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', page)
        return found.group(1) if found else ""

    def post(url: str, *fields: str) -> str:
        words = [
            "curl",
            "-k",
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-c",
            str(jar),
            "-b",
            str(jar),
        ]
        words += ["-H", f"Referer: https://{name}/"]
        for field in fields:
            words += ["--data-urlencode", field]
        return local(*words, url).stdout

    made = post(
        links[0],
        f"csrfmiddlewaretoken={token(links[0])}",
        "username=proofadmin",
        f"password={password}",
        f"password2={password}",
    )
    checks("the first account can be made from elsewhere", made == "302", made)
    jar.unlink(missing_ok=True)
    login = f"https://{name}/login"
    signed = post(
        login, f"csrfmiddlewaretoken={token(login)}", "username=proofadmin", f"password={password}"
    )
    checks("and that account can sign in", signed == "302", signed)
    logged = node.out(
        "grep -lE '/s/[A-Za-z0-9_-]{22}' /var/log/apache2/*access* /var/log/httpd/*access*"
        " 2>/dev/null || true"
    )
    checks("no setup link is in Apache's logs", logged == "", logged)

    done = node.run(f"{install} --web-address {name} --test-certificates --allow '{laptop}'")
    checks(
        "running it again changes nothing",
        done.returncode == 0 and "already installed" in done.stdout,
        done.stdout + done.stderr,
    )
    node.run("systemctl reboot")
    time.sleep(15)
    node.wait()
    deadline = time.monotonic() + 120
    status = None
    while time.monotonic() < deadline:
        status = local("curl", "-k", "-s", "-o", "/dev/null", "-w", "%{http_code}", login).stdout
        if status == "200":
            break
        time.sleep(3)
    checks("after a reboot the web address is back", status == "200", status)
    selinux = node.out("getenforce 2>/dev/null") or "not on this system"
    print(f"[{distro}] SELinux: {selinux}")
    if distro.startswith("rocky"):
        checks("SELinux is enforcing, so this means something", selinux == "Enforcing", selinux)
    found = denials(node)
    checks("SELinux refused nothing", not found, found)

    # --- An install that didn't finish, run again ---------------------------------------------
    node.run("rm /opt/compromise-checker/installed")
    done = node.run(f"{install} --web-address {name} --test-certificates{allow}", timeout=1500)
    checks(
        "an unfinished install carries on when run again, with nobody to ask",
        done.returncode == 0 and "already an account" in done.stdout,
        done.stdout + done.stderr,
    )
    status = local("curl", "-k", "-s", "-o", "/dev/null", "-w", "%{http_code}", login).stdout
    checks("and the web address still works", status == "200", status)

    # --- Then the other answer: only from this machine ----------------------------------------
    node.run("rm /opt/compromise-checker/installed")
    done = node.run(install, timeout=1500)
    checks(
        "answering no afterwards takes the web address down",
        done.returncode == 0 and "Taking down the web address" in done.stdout,
        done.stdout + done.stderr,
    )
    gone = local("curl", "-k", "-s", "-m", "10", "-o", "/dev/null", "-w", "%{http_code}", login)
    checks("nothing answers from elsewhere any more", gone.stdout in ("000", ""), gone.stdout)
    listening = node.out("ss -Hltn | grep -E ':(80|443) ' || true")
    checks("ports 80 and 443 are closed", listening == "", listening)
    checks(
        "and the tool answers on this machine",
        status_of(node, "http://127.0.0.1:8088/login") == "200",
    )
    if distro.startswith("rocky"):
        switch = node.out("getsebool httpd_graceful_shutdown")
        checks("the SELinux switch is off again", switch.endswith("off"), switch)


UPDATE_SERVICE = "compromise-checker-update"


def wait_for(node: "Node", command: str, wanted: str, seconds: int = 420, every: float = 5) -> str:
    """The command's output once it says `wanted`, or whatever it last said. `every`: on a machine
    whose firewall holds off an address that opens SSH connections quickly (about 6 in 30 seconds),
    ask no more often than that, since the shared connection may not survive the install."""
    deadline = time.monotonic() + seconds
    said = ""
    while time.monotonic() < deadline:
        said = node.out(command)
        if wanted in said:
            return said
        time.sleep(every)
    return said


RELEASES = "https://github.com/john-c-houser-tech/compromise-checker/releases/download"


def prove_public(node: "Node", checks, distro: str, web: bool, public: dict) -> None:
    """The published release, as the install page says to run it: downloaded from GitHub, its
    hash checked, then the installer, which downloads and checks the rest. Nothing local, and the
    release built here is not used. The line differs from the page's only in a strict umask (as
    the other routes use) and the flags that stop the installer asking questions."""
    version = public["version"]
    address = node.address
    name = f"{address.replace('.', '-')}.sslip.io"
    host = f"-k -H 'Host: {name}'" if web else ""

    def line(sha256: str, flags: str) -> str:
        return (
            f"(d=$(mktemp -d) && trap 'rm -rf \"$d\"' EXIT"
            f" && curl --tlsv1.2 --proto-redir '=https' -fsSL"
            f' {RELEASES}/v{version}/install.py -o "$d/install.py"'
            f' && echo "{sha256}  $d/install.py" | sha256sum -c -'
            f' && umask 077 && sudo python3 -I "$d/install.py"{flags})'
        )

    done = node.run(line("0" * 64, " --new-machine"))
    checks(
        "a wrong hash stops the line before the installer runs, with nothing changed",
        done.returncode != 0 and "FAILED" in done.stdout + done.stderr and untouched(node),
        done.stdout + done.stderr,
    )
    before = node.out("free -m | awk '/^Mem:/ {print $2, $3}'; df -BM --output=used / | tail -1")
    flags = f" --web-address {name} --test-certificates" if web else " --new-machine" + LOCKDOWN
    started = time.monotonic()
    done = node.run(line(public["sha256"], flags), timeout=1800)
    took = round(time.monotonic() - started)
    print(f"[{distro}] public install took {took}s")
    checks("it installs from the real download", done.returncode == 0, done.stdout + done.stderr)
    if done.returncode:
        print(node.out(f"journalctl -u {UNIT} -n 40 --no-pager"))
        return
    ran = node.out(
        f"{PROGRAM}/current/bin/python -I -c 'import checker; print(checker.__version__)'"
    )
    checks(f"it is version {version}", ran == version, ran)
    kept = f"{PROGRAM}/versions/{version}"
    manifest = node.run(f"test -f {kept}/release.json && test -f {kept}/release.json.minisig")
    checks("the release's signed manifest is kept with it", manifest.returncode == 0, kept)
    checks(
        "the service is running",
        node.out(f"systemctl is-active {UNIT}") == "active",
        node.out(f"systemctl status {UNIT} --no-pager"),
    )
    pid = node.out(f"systemctl show -p MainPID --value {UNIT}")
    checks("as the tool's own account", node.out(f"ps -o user= -p {pid}") == ACCOUNT, pid)
    bound = [line_.split()[3] for line_ in node.out("ss -Hltn | grep ':8088 '").splitlines()]
    checks("only on this machine", bound == ["127.0.0.1:8088"], bound)
    pattern = re.compile(rf"https://{re.escape(name)}/s/\S+") if web else _LINK_LINE
    links = pattern.findall(done.stdout)
    checks("it hands over a link", len(links) == 1, done.stdout)
    if links:
        checks("the link opens", status_of_with(node, links[0], host) == "200", links[0])
    if web:
        shown = wait_for_status(node, f"https://{name}/login", "-k", "200", 180)
        checks("the page answers on its web address", shown == "200", shown)
        issuer = served_certificate_issuer(name)
        checks("the certificate is Let's Encrypt's test one", "STAGING" in issuer, issuer)
    after = node.out("free -m | awk '/^Mem:/ {print $2, $3}'; df -BM --output=used / | tail -1")
    print(f"[{distro}] measure before (RAM total/used MB; disk used): {before!r}")
    print(f"[{distro}] measure after install: {after!r}; took {took}s")
    checks("measured", True, after)
    booted = node.out("cat /proc/sys/kernel/random/boot_id")
    node.run("systemctl reboot")
    node.close()
    time.sleep(15)
    node.wait()
    # on the web route only the proxy holds the secret, so the page is asked for at its address
    asked = (f"https://{name}/login", "-k") if web else ("http://127.0.0.1:8088/login", "")
    checks(
        "the machine really restarted",
        node.out("cat /proc/sys/kernel/random/boot_id") not in ("", booted),
    )
    back = wait_for_status(node, *asked, "200", 180)
    checks("after a reboot the page is back", back == "200", back)
    checks("the service came back", node.out(f"systemctl is-enabled {UNIT}") == "enabled")
    again = pattern.findall(node.out(LINK))
    checks(
        "a link can still be made",
        len(again) == 1 and status_of_with(node, again[0], host) == "200",
        again,
    )
    selinux = node.out("getenforce 2>/dev/null") or "not on this system"
    print(f"[{distro}] SELinux: {selinux}")
    if distro.startswith("rocky"):
        checks("SELinux is enforcing, so this means something", selinux == "Enforcing", selinux)


def prove_update(node: "Node", checks, distro: str, newer: Path, broken: Path) -> None:
    """A newer release got ready by the tool's account and installed by the root service, a refused
    one, one that doesn't answer and is rolled back, and a request file that says nothing."""
    as_account = f"runuser -u {ACCOUNT} -- env CHECKER_HOME={DATA} {PROGRAM}/current/bin/checker"
    outcome = f"cat /var/lib/{UPDATE_SERVICE}/outcome.json 2>/dev/null"
    current = f"readlink {PROGRAM}/current"
    version = f"{PROGRAM}/current/bin/python -I -c 'import checker; print(checker.__version__)'"

    done = node.run(
        "cd /root/release && umask 077 && sudo python3 -I install.py --from /root/release"
        " --new-machine"
    )
    checks("it installs", done.returncode == 0, done.stdout + done.stderr)
    links = _LINK_LINE.findall(done.stdout)
    if done.returncode or not links:
        print(node.out(f"journalctl -u {UNIT} -n 40 --no-pager"))
        return
    unit = node.out(f"systemctl cat {UNIT}")
    checks(
        "the web interface runs through the link's own Python",
        f"ExecStart={PROGRAM}/current/bin/python -P -m checker web" in unit,
        unit,
    )
    checks(
        "the update watcher is running",
        node.out(f"systemctl is-active {UPDATE_SERVICE}.path") == "active",
        node.out(f"systemctl status {UPDATE_SERVICE}.path --no-pager"),
    )
    checks(
        "the signed description is kept beside the version",
        node.out(
            f"ls {PROGRAM}/versions/{VERSION}/release.json"
            f" {PROGRAM}/versions/{VERSION}/release.json.minisig | wc -l"
        )
        == "2",
    )
    checks(
        "root has its own copy of the status script, and the status service uses it",
        node.out(
            f"test -f {PROGRAM}/machine_status.py && systemctl cat {STATUS}.service"
            " | grep -c 'machine_status.py'"
        )
        == "1",
    )
    checks(
        "the status service runs from it",
        node.run(f"systemctl start {STATUS}.service").returncode == 0,
    )

    # Someone makes the first account and signs in: the Updates page knows the version.
    jar = "/root/jar"
    form = (
        f"curl -s -c {jar} -b {jar} '{{url}}' |"
        ' sed -n \'s/.*name="csrfmiddlewaretoken" value="\\([^"]*\\)".*/\\1/p\' | head -1'
    )
    password = "proof-password-" + os.urandom(8).hex()
    token = node.out(form.format(url=links[0]))
    made = node.out(
        f"curl -s -o /dev/null -w '%{{http_code}}' -c {jar} -b {jar} -H 'Referer: http://127.0.0.1:8088/'"
        f" --data-urlencode csrfmiddlewaretoken={token} -d username=proofadmin"
        f" --data-urlencode password={password} --data-urlencode password2={password} '{links[0]}'"
    )
    checks("the first account can be made", made == "302", made)
    login = "http://127.0.0.1:8088/login"
    token = node.out(form.format(url=login))
    signed = node.out(
        f"curl -s -o /dev/null -w '%{{http_code}}' -c {jar} -b {jar} -H 'Referer: http://127.0.0.1:8088/'"
        f" --data-urlencode csrfmiddlewaretoken={token} -d username=proofadmin"
        f" --data-urlencode password={password} '{login}'"
    )
    checks("and sign in", signed == "302", signed)
    page = node.out(f"curl -s -b {jar} http://127.0.0.1:8088/manage/updates")
    checks(
        "the Updates page knows the version the installer kept",
        f"<strong>{VERSION}</strong>" in page and "not installed by the installer" not in page,
        page[-1500:],
    )

    # --- Refusals on the account's side, with nothing handed over -----------------------------
    # The account reads the releases, so they go where it can: not under /root.
    shared = "/srv/cc-proof"
    node.run(f"mkdir -p {shared} && cp -r /root/release {shared}/release && chmod -R a+rX {shared}")
    done = node.run(f"{as_account} update --from {shared}/release")
    checks(
        "the release that's running isn't newer, so it's refused",
        done.returncode == 1 and "isn't newer" in done.stderr,
        done.stdout + done.stderr,
    )
    node.copy(newer, f"{shared}/newer")
    node.run(
        f"cp -r {shared}/newer {shared}/tampered"
        f" && sed -i '1s/^./X/' {shared}/tampered/requirements.lock && chmod -R a+rX {shared}"
    )
    done = node.run(f"{as_account} update --from {shared}/tampered")
    checks(
        "a changed file in a newer release is refused",
        done.returncode == 1 and "requirements.lock" in done.stderr,
        done.stdout + done.stderr,
    )
    checks("nothing was handed over", node.out(f"ls {DATA}/updates/request 2>/dev/null") == "")

    # --- The root service takes nothing from the request file -------------------------------
    node.run(
        f"runuser -u {ACCOUNT} -- sh -c 'mkdir -p -m 700 {DATA}/updates &&"
        f" echo /etc/shadow > {DATA}/updates/request'"
    )
    said = wait_for(node, outcome, '"outcome"', seconds=120)
    checks(
        "a request with nothing waiting installs nothing, and says so",
        '"failed"' in said and "nothing is waiting" in said and node.out(current).endswith(VERSION),
        said,
    )
    checks("the request file is gone", node.out(f"ls {DATA}/updates/request 2>/dev/null") == "")

    # --- The update ---------------------------------------------------------------------------
    started = time.monotonic()
    done = node.run(f"{as_account} update --from {shared}/newer", timeout=1500)
    checks(
        "the account gets a newer release ready and hands it over",
        done.returncode == 0 and "ready" in done.stdout,
        done.stdout + done.stderr,
    )
    said = wait_for(node, outcome, '"installed"')
    took = round(time.monotonic() - started)
    print(f"[{distro}] update took {took}s")
    checks("the root service installed it", '"installed"' in said, said)
    if '"installed"' not in said:
        print(node.out(f"journalctl -u {UPDATE_SERVICE} -n 60 --no-pager"))
        return
    checks("current points at the new version", node.out(current).endswith("/versions/9.9.10"))
    checks("and that version runs", node.out(version) == "9.9.10", node.out(version))
    checks(
        "the web interface is back",
        node.out(f"systemctl is-active {UNIT}") == "active"
        and status_of(node, "http://127.0.0.1:8088/login") == "200",
        node.out(f"systemctl status {UNIT} --no-pager"),
    )
    checks("the previous version is kept", node.out(f"ls -d {PROGRAM}/versions/{VERSION}") != "")
    checks(
        "root's working copy is cleared away",
        node.out(f"ls {PROGRAM}/staged 2>/dev/null | wc -l") == "0",
        node.out(f"ls -R {PROGRAM}/staged 2>/dev/null"),
    )
    checks(
        "root wrote nothing in the account's folder",
        node.out(f"find {DATA} -user root 2>/dev/null") == "",
        node.out(f"find {DATA} -user root 2>/dev/null"),
    )
    checks(
        "the tool still can't change its own program",
        node.out(
            f"cd / && runuser -u {ACCOUNT} -- find {PROGRAM}/ -writable -not -type l -print -quit"
        )
        == "",
    )
    checks(
        "the status service still runs",
        node.run(f"systemctl start {STATUS}.service").returncode == 0,
    )
    page = node.out(f"curl -s -b {jar} http://127.0.0.1:8088/manage/updates")
    checks(
        "the Updates page shows the outcome, to the same signed-in person",
        "<strong>9.9.10</strong>" in page and "was installed" in page,
        page[-1500:],
    )
    checks("SELinux refused nothing", denials(node) == "", denials(node))

    # --- A version that doesn't answer is rolled back -----------------------------------------
    node.copy(broken, f"{shared}/broken")
    node.run(f"chmod -R a+rX {shared}")
    done = node.run(f"{as_account} update --from {shared}/broken", timeout=1500)
    checks(
        "a broken release is got ready like any other",
        done.returncode == 0,
        done.stdout + done.stderr,
    )
    said = wait_for(node, outcome, '"rolled back"')
    checks(
        "the root service rolled it back", '"rolled back"' in said and "didn't answer" in said, said
    )
    if '"rolled back"' not in said:
        print(node.out(f"journalctl -u {UPDATE_SERVICE} -n 60 --no-pager"))
    checks(
        "current points at the version before it", node.out(current).endswith("/versions/9.9.10")
    )
    checks(
        "and the web interface answers again",
        node.out(f"systemctl is-active {UNIT}") == "active"
        and status_of(node, "http://127.0.0.1:8088/login") == "200",
        node.out(f"journalctl -u {UNIT} -n 20 --no-pager"),
    )
    checks(
        "the broken version is gone", node.out(f"ls -d {PROGRAM}/versions/9.9.11 2>/dev/null") == ""
    )
    page = node.out(f"curl -s -b {jar} http://127.0.0.1:8088/manage/updates")
    checks("the page says it went back", "went back to 9.9.10" in page, page[-1500:])


HELPER_PORT = 8123


def stackscript_text(release: Path, downloads: str) -> str:
    """Linode's form for the proof's release, as scripts/release.py makes it, pointed at where the
    proof serves the release, with Let's Encrypt's staging asked for."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("release_script", ROOT / "scripts" / "release.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    from checker import releases

    data = (release / "release.json").read_bytes()
    manifest = releases.Manifest.model_validate(json.loads(data))
    return module.stackscript_for(
        manifest,
        manifest.files["install.py"].sha256,
        downloads=downloads,
        extra_flags="flags+=(--test-certificates)",
    )


def prove_linode_form(
    api, distro: str, region: str, release: Path, place: Path, checks, keep_minutes: float = 0
) -> None:
    """A Linode made from the form, with no terminal: the StackScript downloads the release from a
    helper server standing in for GitHub, runs the installer with the form's answers, and the link
    appears above the console's login prompt until the first account exists."""
    key = place / "key"
    subprocess.run(  # noqa: S603
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],  # noqa: S607
        check=True,
    )
    public = key.with_suffix(".pub").read_text().strip()
    helper_label = proof.run_label(f"{distro}-helper")
    helper = api.create(helper_label, proof.IMAGES["ubuntu24.04"], region, public)
    script_id = None
    made = None
    try:
        server = Node(helper["ipv4"][0], key, place / "known-helper")
        server.wait()
        server.run(f"mkdir -p /srv/v{VERSION}")
        server.copy(release, "/tmp/release")
        server.run(f"cp /tmp/release/* /srv/v{VERSION}/ && chmod -R a+rX /srv")
        # Detached from the SSH session, or the session never ends.
        server.run(
            f"setsid -f python3 -m http.server {HELPER_PORT} --directory /srv"
            " > /var/log/helper.log 2>&1 < /dev/null; sleep 2"
        )
        downloads = f"http://{helper['ipv4'][0]}:{HELPER_PORT}"
        served = local(
            "curl",
            "-fsS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            f"{downloads}/v{VERSION}/install.py",
        ).stdout
        checks("the helper serves the release", served == "200", served)

        script = api.create_stackscript(
            proof.run_label(f"{distro}-form"),
            proof.IMAGES[distro],
            stackscript_text(release, downloads),
        )
        script_id = script["id"]
        fields = {field["name"] for field in script.get("user_defined_fields", [])}
        checks(
            "Linode reads the five fields from the script",
            fields
            == {
                "web_address",
                "allowed",
                "root_login_off",
                "ssh_key_logins_only",
                "block_login_failures",
            },
            sorted(fields),
        )
        answers = {  # every field, as Cloud Manager sends them, an empty one included
            "web_address": "auto",
            "allowed": "",
            "root_login_off": "no",
            "ssh_key_logins_only": "no",
            "block_login_failures": "yes",
        }
        # Linode puts the script at /root/StackScript and runs it at first boot. A field left out
        # of stackscript_data makes it skip the script without a word, so every field is sent.
        made = api.create(
            proof.run_label(distro), proof.IMAGES[distro], region, public, script_id, answers
        )
        counted = api.call("GET", f"/linode/stackscripts/{script_id}").get("deployments_total")
        checks("Linode counts the deployment against the StackScript", counted == 1, counted)
        node = Node(made["ipv4"][0], key, place / "known")
        node.wait()
        address = made["ipv4"][0]
        name = f"{address.replace('.', '-')}.sslip.io"
        started = time.monotonic()
        # The form's "yes" to holding off login failures limits new SSH connections, so ask slowly.
        # The script's own last line: the marker comes before the console note and the prompt.
        said = wait_for(
            node,
            f"test -f {PROGRAM}/installed"
            " && grep -q 'Done at' /var/log/compromise-checker-install.log && echo installed",
            "installed",
            seconds=1200,
            every=30,
        )
        took = round(time.monotonic() - started)
        print(f"[{distro}] the form's install took {took}s after the machine answered")
        log = node.out("cat /var/log/compromise-checker-install.log 2>/dev/null")
        checks("the form's install finished", said == "installed", log[-2500:])
        if said != "installed":
            # Linode runs a StackScript through cloud-init: its records say whether it ran at all.
            for command in (
                "cloud-init status --long 2>&1",
                "tail -n 60 /var/log/cloud-init-output.log 2>&1",
                "cd /var/lib/cloud/instance && wc -c user-data.txt vendor-data*.txt 2>&1",
                "ls -la /var/log/compromise-checker-install.log /root 2>&1",
                "journalctl -b --no-pager -o cat -u cloud-final -u cloud-config 2>&1 | tail -n 40",
                f"journalctl -u {UNIT} -n 20 --no-pager 2>&1",
            ):
                print(f"[{distro}] $ {command}\n{node.out(command)}")
            return
        checks(
            "it logged what it did, with the trial name",
            "Done at" in log and name in log,
            f"expected {name}; log starts: {log[:700]!r}",
        )
        checks(
            "the service runs as the tool's account",
            node.out(f"systemctl is-active {UNIT}") == "active"
            and node.out(f"ps -o user= -p $(systemctl show -p MainPID --value {UNIT})") == ACCOUNT,
        )
        issue = node.out("cat /etc/issue")
        links = re.findall(rf"https://{re.escape(name)}/s/\S+", issue)
        checks("the link is above the console's login prompt", len(links) == 1, f"{name}: {issue}")
        checks(
            "and the distribution's own text is still there",
            issue.rstrip().endswith("\\l") or "Kernel" in issue or "\\n" in issue,
            issue,
        )
        # Apache answers for the name once its certificate has come: usually under a minute.
        status = wait_for_status(node, f"https://{name}/login", "-k", "200", seconds=180)
        checks("the page answers by the name, through Apache", status == "200", status)
        if not links:
            return
        checks(
            "the link opens from elsewhere",
            local("curl", "-k", "-s", "-o", "/dev/null", "-w", "%{http_code}", links[0]).stdout
            == "200",
        )
        # ufw's limit on Ubuntu 24.04; SSH's own penalties elsewhere, which `sshd -T` shows with
        # their values when on ("persourcepenalties crash:90 authfail:5 ...") and as "no" when off.
        penalties = node.out("sshd -T 2>/dev/null | grep -i persourcepenalties")
        checks(
            "the form's yes was applied: login failures are held off",
            "LIMIT" in node.out("ufw status 2>/dev/null")
            or (penalties.startswith("persourcepenalties ") and "authfail:" in penalties),
            node.out("ufw status 2>/dev/null") + "\n" + penalties,
        )
        checks(
            "the form's no was kept: root can still log in",
            node.out("sshd -T | grep -i permitrootlogin") != "permitrootlogin no",
        )
        # Someone elsewhere makes the first account; the note comes off the console within the hour.
        jar = Path(tempfile.mkdtemp()) / "jar"
        page = local("curl", "-k", "-s", "-c", str(jar), "-b", str(jar), links[0]).stdout
        found = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', page)
        password = "proof-password-" + os.urandom(8).hex()
        words = [
            "curl",
            "-k",
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-c",
            str(jar),
            "-b",
            str(jar),
        ]
        words += [
            "-H",
            f"Referer: https://{name}/",
            "--data-urlencode",
            f"csrfmiddlewaretoken={found.group(1) if found else ''}",
        ]
        words += [
            "-d",
            "username=proofadmin",
            "--data-urlencode",
            f"password={password}",
            "--data-urlencode",
            f"password2={password}",
        ]
        checks(
            "the first account can be made from the link", local(*words, links[0]).stdout == "302"
        )
        node.run(f"systemctl start {STATUS}.service")
        issue = node.out("cat /etc/issue")
        checks(
            "the note is gone from the console once the account exists",
            "Compromise Checker" not in issue,
            issue,
        )
        checks("SELinux refused nothing", denials(node) == "", denials(node))
        jar.unlink(missing_ok=True)
        jar.parent.rmdir()
    finally:
        if keep_minutes and made is not None:  # to look at it, passed or failed
            print(
                f"[{distro}] kept for {keep_minutes} minutes: ssh -i {key} root@{made['ipv4'][0]}"
            )
            time.sleep(keep_minutes * 60)
        if script_id is not None:
            try:
                api.delete_stackscript(script_id)
            except Exception as exc:  # noqa: BLE001
                print(f"[{distro}] could not delete the StackScript: {exc}")
        for linode in (helper, made):
            if linode is not None:
                try:
                    api.delete(linode["id"])
                except Exception as exc:  # noqa: BLE001
                    print(f"[{distro}] could not delete {linode['label']}: {exc}")


def status_of_with(node: "Node", url: str, extra: str) -> str:
    return node.out(f"curl -s -o /dev/null -w '%{{http_code}}' {extra} '{url}'")


def wait_for_status(node: "Node", url: str, extra: str, wanted: str, seconds: int = 120) -> str:
    """The status once it's `wanted`, asking every 30 seconds (the firewall may limit new SSH
    connections), or the last one seen."""
    deadline = time.monotonic() + seconds
    status = ""
    while time.monotonic() < deadline:
        status = status_of_with(node, url, extra)
        if status == wanted:
            return status
        time.sleep(30)
    return status


# --- Omarchy: someone's own computer (the Arch and Omarchy plan, decision 5; O.1c) ----------------
OMARCHY = "omarchy"
OMARCHY_INSTALL = "cd /root/release && umask 077 && python3 -I install.py --from /root/release"
HOOK = "/etc/pacman.d/hooks/compromise-checker-python.hook"
MENU = "/usr/local/share/applications/compromise-checker.desktop"
ICON = "/usr/local/share/icons/hicolor/scalable/apps/compromise-checker.svg"
# What decision 5 leaves as it was: the firewall, SSH's settings, sleep, and the packages (pango,
# taken away to see pacman asked, is put back at the same version). Each part must answer, so two
# failures can't compare equal; sleep's targets answer "masked" or "static" with a status of 1.
LEFT_ALONE = (
    "set -eo pipefail; ufw status verbose;"
    " find /etc/ssh -path '/etc/ssh/sshd_config*' -type f -exec sha256sum {} + | sort;"
    " systemctl is-enabled sleep.target suspend.target hibernate.target hybrid-sleep.target"
    " suspend-then-hibernate.target || true; pacman -Q | sha256sum"
)
HEALTHY = "Compromise Checker still starts with this machine's Python: nothing to repair."
# The installed version and the running service: neither changes when nothing should.
AS_IT_IS = f"readlink {PROGRAM}/current; systemctl show -p MainPID --value {UNIT}"


def with_terminal(command: str, answers: str) -> str:
    """`command` on a terminal of its own (util-linux's script), `answers` typed into it: the
    Omarchy install asks for a yes and stops without a terminal."""
    typed = answers.replace("\n", "\\n")
    return f"printf '{typed}' | script -qefc {shlex.quote(command)} /dev/null"


def boot_id(node: "Node") -> str:
    return node.out("cat /proc/sys/kernel/random/boot_id")


def prove_omarchy(node: "Node", checks, release: Path) -> None:
    """The install on an Arch server made Omarchy by its own setup steps."""
    # A file run with nothing on its standard input: sent on stdin to `bash -s`, a step that
    # reads stdin (omarchy-apply-system, gum, mise) would swallow the rest and bash end with 0.
    node.run("cat > /root/omarchy-setup.sh", input=proof.omarchy_only_script())
    setup = node.run(
        "bash /root/omarchy-setup.sh </dev/null && grep -qx ID=omarchy /etc/os-release",
        timeout=proof.setup_timeout(OMARCHY),
    )
    checks("Omarchy's setup, and it's Omarchy", setup.returncode == 0, setup.stderr[-3000:])
    if setup.returncode:
        return
    # Omarchy turns ufw on at boot, letting nothing in: SSH is let in and ufw turned on now, so
    # the reboot below doesn't lock the proof out (and the install is seen to leave a firewall
    # that's on as it was). Omarchy's setup writes ENABLED=yes for the next boot with nothing
    # loaded yet, and ufw then tries to change rules that aren't there ("problem running", the
    # first run, 2026-12-19): it's set to what's true first.
    firewall = node.run(
        "sed -i 's/^ENABLED=.*/ENABLED=no/' /etc/ufw/ufw.conf"
        " && ufw allow 22/tcp >/dev/null && ufw --force enable >/dev/null"
        " && ufw status | grep -q '^Status: active'"
    )
    checks("SSH let in and ufw on", firewall.returncode == 0, firewall.stdout + firewall.stderr)
    if firewall.returncode:
        return
    baseline = node.run(LEFT_ALONE)
    checks("what's left alone can be read", baseline.returncode == 0, baseline.stderr)
    if baseline.returncode:
        return
    before = baseline.stdout

    def left_alone() -> bool:
        now = node.run(LEFT_ALONE)
        if now.returncode or now.stdout != before:
            print(f"[omarchy] changed:\n{before}\n---\n{now.stdout}{now.stderr}")
            return False
        return True

    def nothing_changed() -> bool:
        return left_alone() and untouched(node)

    node.copy(release, "/root/release")
    node.run("cp -r /root/release /root/bad && sed -i '1s/^./X/' /root/bad/requirements.lock")
    done = node.run("python3 /root/bad/install.py --from /root/bad")
    checks(
        "a changed file is refused, with nothing changed",
        done.returncode == 1
        and "isn't the file that was signed" in done.stderr
        and nothing_changed(),
        done.stdout + done.stderr,
    )
    node.run("rm -rf /root/bad")
    done = node.run(OMARCHY_INSTALL)
    checks(
        "with nobody to say yes, it stops, with nothing changed",
        done.returncode == 1 and "in a terminal" in done.stderr and nothing_changed(),
        done.stdout + done.stderr,
    )
    done = node.run(OMARCHY_INSTALL + " --new-machine")
    checks(
        "a server's options are refused, with nothing changed",
        done.returncode == 1 and "--new-machine" in done.stderr and nothing_changed(),
        done.stdout + done.stderr,
    )
    done = node.run(with_terminal(OMARCHY_INSTALL, "no\n"))
    checks(
        "the note on the keys is shown, and a no stops it, with nothing changed",
        done.returncode == 1
        and "administrator on every server" in done.stdout
        and "changed nothing" in done.stdout
        and nothing_changed(),
        done.stdout + done.stderr,
    )

    # --- pacman's command: pango taken away first, so there is one to ask about ---------------
    node.run("pacman -Rdd --noconfirm pango >/dev/null")
    missing = "pacman -Q pango >/dev/null 2>&1 || echo missing"
    done = node.run(with_terminal(OMARCHY_INSTALL, "yes\nno\n"))
    checks(
        "pacman's command is shown, and a no to it stops before it runs",
        done.returncode == 1
        and "pacman -S --needed --noconfirm pango" in done.stdout
        and "Stopped before installing anything" in done.stdout
        and node.out(missing) == "missing"
        and untouched(node),
        done.stdout + done.stderr,
    )
    started = time.monotonic()
    done = node.run(with_terminal(OMARCHY_INSTALL, "yes\nyes\n"), timeout=1800)
    print(f"[omarchy] install took {round(time.monotonic() - started)}s")
    said = done.stdout
    checks("it installs, after two yeses", done.returncode == 0, said + done.stderr)
    checks("pango was installed", node.out(missing) == "", said)
    checks("and nothing else on the computer changed", left_alone())
    links = _LINK_LINE.findall(said)
    checks("it hands over a link", len(links) == 1, said)
    checks("and says it's in the menu", "in the menu as Compromise Checker" in said, said)
    if done.returncode or not links:
        print(node.out(f"journalctl -u {UNIT} -n 40 --no-pager"))
        return
    checks("the link opens", status_of(node, links[0]) == "200", links[0])
    pid = node.out(f"systemctl show -p MainPID --value {UNIT}")
    checks(
        "the service runs as the tool's own account", node.out(f"ps -o user= -p {pid}") == ACCOUNT
    )
    listening = node.out("ss -Hltn | grep ':8088 '")
    checks(
        "only on this computer",
        [line.split()[3] for line in listening.splitlines()] == ["127.0.0.1:8088"],
        listening,
    )
    checks(
        "its folder and key are private",
        node.out(f"stat -c '%a %U' {HOME} {DATA} {DATA}/keys/evidence-identity.txt").split("\n")
        == [f"700 {ACCOUNT}"] * 2 + [f"600 {ACCOUNT}"],
    )
    found = node.run(
        f"cd / && runuser -u {ACCOUNT} -- find {PROGRAM}/ -writable -not -type l -print -quit"
    )
    checks(
        "the tool can't change its own program",
        found.returncode == 0 and found.stdout.strip() == "",
        found.stdout + found.stderr,
    )
    checks(
        "the menu entry, its icon and pacman's hook are root's, readable by all",
        node.out(f"stat -c '%a %U' {MENU} {ICON} {HOOK}").split("\n") == ["644 root"] * 3,
    )
    valid = node.run(
        f"command -v desktop-file-validate >/dev/null || exit 0; desktop-file-validate {MENU}"
    )
    checks("the menu entry is valid", valid.returncode == 0, valid.stdout + valid.stderr)
    checks(
        "the version keeps its release, installer included",
        node.out(f"ls {PROGRAM}/current/release/install.py") != "",
    )
    pdf = node.run(
        f"runuser -u {ACCOUNT} -- {PROGRAM}/current/bin/python -I -c"
        " \"from weasyprint import HTML; print(len(HTML(string='<p>x</p>').write_pdf()))\""
    )
    checks(
        "a PDF can be made with Omarchy's pango",
        pdf.returncode == 0 and pdf.stdout.strip().isdigit(),
        pdf.stdout + pdf.stderr,
    )
    as_it_was = node.out(AS_IT_IS)
    done = node.run(OMARCHY_INSTALL)
    checks(
        "running it again changes nothing",
        done.returncode == 0
        and "already installed" in done.stdout
        and node.out(AS_IT_IS) == as_it_was,
        done.stdout + done.stderr,
    )

    # --- A Python update: the tool's folder no longer fits, and pacman's hook builds it again ---
    kept = f"{PROGRAM}/current/release"
    repair = f"python3 -I -B {kept}/install.py --repair --from {kept}"
    done = node.run(repair)
    checks(
        "--repair with nothing wrong does nothing",
        done.returncode == 0 and HEALTHY in done.stdout and node.out(AS_IT_IS) == as_it_was,
        done.stdout + done.stderr,
    )
    starts = f"{PROGRAM}/current/bin/python -I -c 'import checker'"
    node.run(f"mkdir -p /root/moved && mv {PROGRAM}/current/lib/python3.* /root/moved/")
    checks("with its Python folder gone, the tool doesn't start", node.run(starts).returncode != 0)
    done = node.run("pacman -S --noconfirm python 2>&1", timeout=1800)
    checks(
        "pacman's hook builds it again after Python is installed",
        "Building version 9.9.9 again" in done.stdout
        and "Compromise Checker 9.9.9 runs." in done.stdout,
        done.stdout[-3000:],
    )
    checks("and it starts", node.run(starts).returncode == 0)
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline and status_of(node, "http://127.0.0.1:8088/login") != "200":
        time.sleep(3)
    checks("and the page answers", status_of(node, "http://127.0.0.1:8088/login") == "200")

    # --- A reboot -------------------------------------------------------------------------------
    # NetworkManager and greetd, which Omarchy's setup left stopped (readonly_proof: they would
    # take over Linode's network and console), stay off through it: a laptop has them, a Linode
    # can't. systemd-resolved, only names, runs as Omarchy has it. Omarchy's setup also turns off
    # systemd-networkd, which Linode's Arch image brings its network up with
    # (install/hardware/network.sh), so it's turned back on: with neither, the Linode came back
    # with no network (the second run, 2026-12-19).
    network = node.run(
        "systemctl mask NetworkManager.service greetd.service"
        " && systemctl enable systemd-networkd.service"
        # Omarchy moves a stock DHCP file aside (omarchy-networkd-retired-*): put back if needed.
        " && { ls /etc/systemd/network/*.network >/dev/null 2>&1"
        " || cp /etc/systemd/network/omarchy-networkd-retired-*/*.network /etc/systemd/network/; }"
        " && ls /etc/systemd/network/*.network"
        " && { ls -d /etc/systemd/network/omarchy-networkd-retired-* 2>/dev/null; true; }"
        " && { readlink /etc/resolv.conf; true; }"
    )
    checks(
        "Linode's own network is set to come back",
        network.returncode == 0,
        network.stdout + network.stderr,
    )
    if network.returncode:
        return
    booted = boot_id(node)
    node.run("systemctl reboot")
    node.close()
    time.sleep(15)
    try:
        node.wait()
    except RuntimeError as exc:
        checks("it answers after a reboot", False, exc)
        return
    now = boot_id(node)
    checks("it rebooted", bool(now) and now != booted, f"{booted} -> {now}")
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline and status_of(node, "http://127.0.0.1:8088/login") != "200":
        time.sleep(3)
    checks(
        "after a reboot the page is back", status_of(node, "http://127.0.0.1:8088/login") == "200"
    )
    after = _LINK_LINE.findall(node.out(LINK))
    checks("a link can still be made", len(after) == 1 and status_of(node, after[0]) == "200")


def prove(
    api,
    distro: str,
    region: str,
    release: Path | None,
    work: Path,
    route: str = "local",
    keep_minutes: float = 0,
    more: dict | None = None,
) -> list:
    results = []

    def checks(what: str, good: bool, detail: object = "") -> None:
        results.append((what, good, detail))
        shown = f" (...{str(detail)[-1500:]})" if detail and not good else ""
        print(f"[{distro} {route}] {'PASS' if good else 'FAIL'} {what}{shown}")

    place = work / f"{distro}-{route}"
    place.mkdir()
    if route == "linode-form":
        prove_linode_form(api, distro, region, release, place, checks, keep_minutes)
        return results
    key = place / "key"
    subprocess.run(  # noqa: S603
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],  # noqa: S607
        check=True,
    )
    label = proof.run_label(distro)
    public = key.with_suffix(".pub").read_text().strip()
    size = proof.SIZES.get(distro, proof.NANODE)
    try:
        made = api.create(label, proof.IMAGES[distro], region, public, size=size)
    except Exception:  # an answer lost on the way may still have made it: look before trying again
        time.sleep(15)
        made = api.find(label) or api.create(label, proof.IMAGES[distro], region, public, size=size)
    try:
        node = Node(made["ipv4"][0], key, place / "known")
        node.wait()
        if distro == OMARCHY:
            prove_omarchy(node, checks, release)
            return results
        if route in ("public-local", "public-web"):
            prove_public(node, checks, distro, route == "public-web", more["public"])
            return results
        node.copy(release, "/root/release")
        if route == "web":
            prove_web(node, checks, distro)
            return results
        if route == "update":
            prove_update(node, checks, distro, more["newer"], more["broken"])
            return results

        # --- Refusals, each leaving the machine as it was ---------------------------------------
        node.run("cp -r /root/release /root/bad && sed -i '1s/^./X/' /root/bad/requirements.lock")
        done = node.run("python3 /root/bad/install.py --from /root/bad --new-machine")
        checks(
            "a changed file is refused, with nothing changed",
            done.returncode == 1
            and "isn't the file that was signed" in done.stderr
            and untouched(node),
            done.stdout + done.stderr,
        )
        node.run("rm -rf /root/bad; cp -r /root/release /root/bad")
        node.run(
            "python3 - <<'EOF'\n"
            "from pathlib import Path\n"
            "p = Path('/root/bad/release.json')\n"
            "p.write_text(p.read_text().replace('9.9.9', '1.0.0'))\n"
            "EOF"
        )
        done = node.run("python3 /root/bad/install.py --from /root/bad --new-machine")
        checks(
            "a changed list of files is refused, with nothing changed",
            done.returncode == 1 and "doesn't match" in done.stderr and untouched(node),
            done.stdout + done.stderr,
        )
        node.run(
            "nohup python3 -m http.server 8123 >/dev/null 2>&1 & echo $! > /root/other; sleep 2"
        )
        done = node.run("python3 /root/release/install.py --from /root/release")
        checks(
            "signs of other use stop it when nobody can be asked, with nothing changed",
            done.returncode == 1 and "nobody here to ask" in done.stderr and untouched(node),
            done.stdout + done.stderr,
        )
        node.run("kill $(cat /root/other); while ss -Hltn | grep -q ':8123 '; do sleep 1; done")

        # --- Planted code, run without -I, stops there as the missing folder says -----------------
        node.run(PLANT)
        done = node.run(
            "cd /root/plant && python3 /root/release/install.py --from /root/nowhere --new-machine"
        )
        checks(
            "planted code beside it doesn't run, even without -I",
            done.returncode == 1
            and "Couldn't read" in done.stderr
            and node.out(f"ls {PLANTED} 2>/dev/null") == "",
            done.stdout + done.stderr,
        )

        # --- The install, as the documented line runs it, under a strict umask --------------------
        started = time.monotonic()
        done = node.run(
            "cd /root/release && umask 077 && sudo python3 -I install.py --from /root/release"
            + LOCKDOWN
        )
        took = round(time.monotonic() - started)
        print(f"[{distro}] install took {took}s")
        checks("it installs", done.returncode == 0, done.stdout + done.stderr)
        checks("no planted code ran", node.out(f"ls {PLANTED} 2>/dev/null") == "")
        links = _LINK_LINE.findall(done.stdout)
        checks("it hands over a link", len(links) == 1, done.stdout)
        if done.returncode or not links:
            print(node.out(f"journalctl -u {UNIT} -n 40 --no-pager"))
            return results
        checks("the link opens", status_of(node, links[0]) == "200", links[0])
        checks(
            "the service is running",
            node.out(f"systemctl is-active {UNIT}") == "active",
            node.out(f"systemctl status {UNIT} --no-pager"),
        )
        pid = node.out(f"systemctl show -p MainPID --value {UNIT}")
        checks(
            "as the tool's own account",
            node.out(f"ps -o user= -p {pid}") == ACCOUNT,
            pid,
        )
        listening = node.out("ss -Hltn | grep ':8088 '")
        bound = [line.split()[3] for line in listening.splitlines()]
        checks("only on this machine", bound == ["127.0.0.1:8088"], listening)
        checks("the sign-in page answers", status_of(node, "http://127.0.0.1:8088/login") == "200")
        checks(
            "its folder is private",
            node.out(f"stat -c '%a %U' {HOME} {DATA}").split("\n") == [f"700 {ACCOUNT}"] * 2,
        )
        checks(
            "the evidence key is there, readable only by the tool",
            node.out(f"stat -c '%a %U' {DATA}/keys/evidence-identity.txt") == f"600 {ACCOUNT}",
        )
        found = node.run(
            f"cd / && runuser -u {ACCOUNT} -- find {PROGRAM}/ -writable -not -type l -print -quit"
        )
        checks(
            "the tool can't change its own program",
            found.returncode == 0 and found.stdout.strip() == "",
            found.stdout + found.stderr,
        )
        checks("sleep is off", node.out("systemctl is-enabled suspend.target") == "masked")
        installed_said = done.stdout
        prove_lockdown(node, checks, distro, installed_said)

        # --- A new link -------------------------------------------------------------------------
        again = _LINK_LINE.findall(node.out(LINK))
        checks("the link can be shown again", len(again) == 1)
        checks("the new one opens", status_of(node, again[0]) == "200")
        checks("the old one stops working", status_of(node, links[0]) != "200")
        refused = node.run(f"su -s /bin/sh nobody -c {LINK}")
        checks(
            "the command needs an administrator",
            refused.returncode == 1 and "Run this with sudo" in refused.stderr,
            refused.stderr,
        )

        # --- The daily timer, under the same limits as the web interface ------------------------
        uid = node.out(f"id -u {ACCOUNT}")
        unit = node.out(f"systemctl cat {UNIT}")
        service = unit.split("[Service]")[1].split("[Install]")[0]
        limits = " ".join(
            f"-p '{line}'"
            for line in service.splitlines()
            if line.strip() and not line.startswith(("ExecStart=", "Restart"))
        )
        done = node.run(
            f"systemd-run --wait --pipe {limits} {PROGRAM}/current/bin/checker"
            " schedule install --at 03:00"
        )
        checks(
            "the daily check can be set from inside the limits",
            done.returncode == 0,
            done.stdout + done.stderr,
        )
        timer = user_systemctl(uid, "list-timers --all --no-pager")
        checks("its timer is running", "compromise-checker" in node.out(timer), node.out(timer))

        # --- Running it again, and a reboot -----------------------------------------------------
        done = node.run("python3 /root/release/install.py --from /root/release")
        checks(
            "running it again changes nothing",
            done.returncode == 0 and "already installed" in done.stdout,
            done.stdout + done.stderr,
        )
        node.run("systemctl reboot")
        node.close()
        time.sleep(15)
        node.wait()
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            if status_of(node, "http://127.0.0.1:8088/login") == "200":
                break
            time.sleep(3)
        checks(
            "after a reboot the page is back",
            status_of(node, "http://127.0.0.1:8088/login") == "200",
        )
        checks(
            "the service came back as itself", node.out(f"systemctl is-enabled {UNIT}") == "enabled"
        )
        checks("the timer came back", "compromise-checker" in node.out(timer), node.out(timer))
        refused = node.fresh_login("root", "-o", "PubkeyAuthentication=no")
        checks("passwords are still refused", passwords_refused(refused), refused.stderr)
        checks(
            "the machine's notes came back",
            node.out("systemctl is-enabled compromise-checker-status.timer") == "enabled",
        )
        after = _LINK_LINE.findall(node.out(LINK))
        checks("a link can still be made", len(after) == 1 and status_of(node, after[0]) == "200")
        selinux = node.out("getenforce 2>/dev/null") or "not on this system"
        print(f"[{distro}] SELinux: {selinux}")
        if distro.startswith("rocky"):
            checks("SELinux is enforcing, so this means something", selinux == "Enforcing", selinux)

        # --- What the page has to be able to do -------------------------------------------------
        pdf = node.run(
            f"systemd-run --wait --pipe {limits} {PROGRAM}/current/bin/python -c"
            " \"from weasyprint import HTML; print(len(HTML(string='<p>x</p>').write_pdf()))\""
        )
        checks(
            "a PDF can be made inside the limits",
            pdf.returncode == 0 and pdf.stdout.strip().isdigit(),
            pdf.stdout + pdf.stderr,
        )
        password = "proof-password-" + os.urandom(8).hex()
        form = (
            "curl -s -c /root/jar -b /root/jar {url} | "
            'sed -n \'s/.*name="csrfmiddlewaretoken" value="\\([^"]*\\)".*/\\1/p\' | head -1'
        )
        token = node.out(form.format(url=f"'{after[0]}'"))
        checks("the setup page has its form", bool(token), token)
        created = node.out(
            f"curl -s -o /dev/null -w '%{{http_code}}' -c /root/jar -b /root/jar"
            f" --data-urlencode csrfmiddlewaretoken={token} -d username=proofadmin"
            f" -d password={password} -d password2={password} '{after[0]}'"
        )
        checks("the first account can be made", created == "302", created)
        node.run("rm -f /root/jar")
        token = node.out(form.format(url="http://127.0.0.1:8088/login"))
        signed_in = node.out(
            f"curl -s -o /dev/null -w '%{{http_code}}' -c /root/jar -b /root/jar"
            f" --data-urlencode csrfmiddlewaretoken={token} -d username=proofadmin"
            f" -d password={password} http://127.0.0.1:8088/login"
        )
        checks("that account can sign in", signed_in == "302", signed_in)
        page = "curl -s -c /root/jar -b /root/jar http://127.0.0.1:8088/"
        text = node.out(page)
        checks("no notice about SSH passwords, which are off", "with a password" not in text)
        if distro.startswith("ubuntu"):
            node.run(f"touch /run/reboot-required && systemctl start {STATUS}.service")
            checks("a waiting restart is noted", machine_status(node).get("restart_needed") is True)
            checks("and shown on the page", "waiting for a restart" in node.out(page))
            node.run(f"rm -f /run/reboot-required && systemctl start {STATUS}.service")
        done = node.run(LINK)
        checks(
            "no link is made once there's an account",
            done.returncode == 1 and "already an account" in done.stdout,
            done.stdout + done.stderr,
        )
        checks("the spent link stops working", status_of(node, after[0]) != "200")
        prove_limit(node, checks, distro, installed_said)
        prove_root_off(node, checks, distro)
        found = denials(node)  # last, to cover all of the above
        checks("SELinux refused nothing", not found, found)
    finally:
        if keep_minutes:
            where = f"ssh -i {key} root@{made['ipv4'][0]}"
            print(f"[{distro} {route}] kept for {keep_minutes} minutes: {where}")
            time.sleep(keep_minutes * 60)
        api.delete(made["id"])
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--distro",
        nargs="+",
        default=SYSTEMS,
        choices=[*SYSTEMS, OMARCHY, "all"],
        help="all: the servers' systems; omarchy (someone's own computer, the local route only)"
        " is proved when named",
    )
    parser.add_argument("--region", default="us-sea")
    parser.add_argument(
        "--route",
        nargs="+",
        default=["local", "web"],
        choices=["local", "web", "update", "linode-form", "public-local", "public-web"],
        help="from this machine only, with a web address, updated to a newer release, or made from"
        " Linode's form (needs a token that may write StackScripts); the public- routes install"
        " the published release from GitHub, ignoring the one built here (need --public-version and"
        " --installer-sha256)",
    )
    parser.add_argument("--public-version", help="the published release the public- routes install")
    parser.add_argument("--installer-sha256", help="the hash the install page gives for install.py")
    parser.add_argument(
        "--keep-minutes", type=float, default=0, help="keep each server this long, to look at it"
    )
    parser.add_argument("--work", type=Path, help="a folder to keep the servers' keys in")
    arguments = parser.parse_args()
    systems = SYSTEMS if "all" in arguments.distro else []
    systems += [system for system in arguments.distro if system not in (*systems, "all")]
    runs = [  # Omarchy, someone's own computer, has only the local route (decision 5)
        (system, route)
        for system in systems
        for route in arguments.route
        if system != OMARCHY or route == "local"
    ]
    if not runs:
        parser.error("omarchy has only the local route: add --route local")
    if OMARCHY in systems and "local" not in arguments.route:
        print("omarchy: only the local route applies there (decision 5); not run")
    routes = {route for _, route in runs}
    if any(route.startswith("public-") for route in routes):
        if not (arguments.public_version and arguments.installer_sha256):
            parser.error("the public- routes need --public-version and --installer-sha256")
        if not re.fullmatch(r"\d+\.\d+\.\d+", arguments.public_version):
            parser.error("--public-version is a plain X.Y.Z")
        if not re.fullmatch(r"[0-9a-f]{64}", arguments.installer_sha256):
            parser.error("--installer-sha256 is the 64 hex digits from the install page")

    def stop(number, _frame):  # so the servers are still deleted when this is killed
        raise SystemExit(128 + number)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    api = proof.Linode(proof.linode_token())
    proof.sweep(api)
    try:
        with tempfile.TemporaryDirectory(prefix="cc-install-", dir=arguments.work) as work:
            key = ProofKey()
            release = None  # the public routes use the published release, not one built here
            if any(not route.startswith("public-") for route in routes):
                release = build_release(Path(work), key=key)
                sign_release(release, key)
            more = {}
            if any(route.startswith("public-") for route in routes):
                more["public"] = {
                    "version": arguments.public_version,
                    "sha256": arguments.installer_sha256,
                }
            if "update" in routes:
                more["newer"] = build_release(Path(work), "9.9.10", key)
                more["broken"] = build_release(Path(work), "9.9.11", key, broken=True)
                for built in (more["newer"], more["broken"]):
                    sign_release(built, key)
            with ThreadPoolExecutor(len(runs)) as pool:
                futures = {
                    f"{system} {route}": pool.submit(
                        prove,
                        api,
                        system,
                        arguments.region,
                        release,
                        Path(work),
                        route,
                        arguments.keep_minutes,
                        more,
                    )
                    for system, route in runs
                }
            failed = 0
            for system, future in futures.items():
                try:
                    results = future.result()
                except Exception as exc:  # one system's trouble doesn't hide the others'
                    print(f"[{system}] FAIL: {exc}")
                    failed += 1
                    continue
                bad = [what for what, good, _ in results if not good]
                word = "FAIL" if bad else "PASS"
                print(f"{system}: {word} ({len(results) - len(bad)} of {len(results)})")
                failed += bool(bad)
    finally:
        proof.sweep_run(api)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    raise SystemExit(main())
