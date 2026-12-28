#!/usr/bin/env python3
"""Install Compromise Checker on a machine of its own (installation plan, I.2).

    sudo python3 -I install.py

This one file is all that's needed, and it only uses what comes with Python, because nothing from
the release may run until the release's signature has been checked. Its version and key are fixed
when a release is built, so it can't be given another release, or one signed by anyone else. That
protects what it installs, not this file: it's the published hash of this file that does that.

It works with Python 3.9, the oldest a supported system starts with. The tool itself runs on a newer
Python that this script installs from the system's own packages."""

import sys

# Python looks for code beside a script first, and this runs as root: a json.py planted in the
# folder would run before anything could be checked. So nothing else is imported until that's shut.
if __name__ == "__main__" and not (sys.flags.isolated or getattr(sys.flags, "safe_path", False)):
    del sys.path[0]

import argparse  # noqa: E402
import base64  # noqa: E402
import contextlib  # noqa: E402
import fnmatch  # noqa: E402
import grp  # noqa: E402
import hashlib  # noqa: E402
import http.client  # noqa: E402
import http.server  # noqa: E402
import ipaddress  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import pwd  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import ssl  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402, S404
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import urllib.error  # noqa: E402
import urllib.request  # noqa: E402
from collections.abc import Callable  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import NamedTuple, Optional  # noqa: E402

VERSION = "@VERSION@"  # fixed when a release is built
RELEASE_KEY = "RWSrQekC3RodNJBjEJsAevGCUsudzjSUpTcGCiIyE/Cj1ISXhnqZOx95"
DOWNLOADS = "https://github.com/john-c-houser-tech/compromise-checker/releases/download"

MANIFEST = "release.json"
SIGNATURE = "release.json.minisig"
REQUIREMENTS = "requirements.lock"
MAX_MANIFEST_BYTES = 64 * 1024
MAX_SIGNATURE_BYTES = 4096
MAX_COMMENT = 1024
MAX_FILE_BYTES = 256 * 1024 * 1024

ACCOUNT = "compromise-checker"
PROGRAM = Path("/opt/compromise-checker")
ACCOUNT_HOME = Path("/var/lib/compromise-checker")
DATA = ACCOUNT_HOME / "data"
UNIT = "compromise-checker-web.service"
UNIT_FILE = Path("/etc/systemd/system") / UNIT
LINK_COMMAND = Path("/usr/local/sbin/compromise-checker-link")
# Each version keeps its whole signed release here, so it can be built again from it: on Omarchy,
# after an update moves Python to a new version (a pacman hook runs the kept installer).
KEPT = "release"
PYTHON_HOOK = Path("/etc/pacman.d/hooks/compromise-checker-python.hook")
# Omarchy's menu lists the desktop entries in the system's data folders (decision 5): one that
# opens the tool's page the way Omarchy opens its own web apps, and the tool's icon.
MENU_ENTRY = Path("/usr/local/share/applications/compromise-checker.desktop")
MENU_ICON = Path("/usr/local/share/icons/hicolor/scalable/apps/compromise-checker.svg")
FINISHED = (
    PROGRAM / "installed"
)  # written last, so an install that stopped part way can be run again
PORT = 8088
ADDRESS = f"http://127.0.0.1:{PORT}"
GO_AHEAD = "I know this machine is in use"
SLEEP_UNITS = ("sleep.target", "suspend.target", "hibernate.target", "hybrid-sleep.target")
PAGE_SECONDS = 180
_CHUNK = 1024 * 1024
_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_PLAIN_ACCOUNTS = {"nobody", "root", "ubuntu", "rocky", "cloud-user", "linode"}
_NO_LOGIN = ("nologin", "false", "sync", "shutdown", "halt")
# What a new system already has open: rpcbind, and systemd holding Cockpit's port until it's used.
# These say nothing about the machine being in use. The firewall step is what closes them.
# systemd also holds port 22 where SSH starts on demand.
_ON_A_NEW_SYSTEM = {("rpcbind", "111"), ("systemd", "9090"), ("systemd", "22")}


class Stop(Exception):
    """Why the install can't go on, in words for the person running it."""


# --- Signatures: Ed25519 (RFC 8032) as minisign uses it ------------------------------------------
# Python's standard library has no Ed25519, and minisign isn't in every system's package sources.
# Only checking is done here, of public data with a public key, so there's nothing secret to protect
# from timing.

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _add(a: tuple, b: tuple) -> tuple:
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    e = (y1 - x1) * (y2 - x2) % _P
    f = (y1 + x1) * (y2 + x2) % _P
    g = 2 * t1 * t2 * _D % _P
    h = 2 * z1 * z2 % _P
    i, j, k, m = f - e, h - g, h + g, f + e
    return (i * j % _P, k * m % _P, j * k % _P, i * m % _P)


def _times(n: int, point: tuple) -> tuple:
    total = (0, 1, 1, 0)
    while n:
        if n & 1:
            total = _add(total, point)
        point = _add(point, point)
        n >>= 1
    return total


def _same(a: tuple, b: tuple) -> bool:
    return (a[0] * b[2] - b[0] * a[2]) % _P == 0 and (a[1] * b[2] - b[1] * a[2]) % _P == 0


def _decode_point(raw: bytes) -> Optional[tuple]:
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= _P:
        return None
    square = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(square, (_P + 3) // 8, _P)
    if (x * x - square) % _P:
        x = x * _SQRT_M1 % _P
    if (x * x - square) % _P:
        return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = _P - x
    return (x, y, 1, x * y % _P)


_B_Y = 4 * pow(5, _P - 2, _P) % _P
_BASE = _decode_point(_B_Y.to_bytes(32, "little"))


def ed25519_good(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(signature) != 64:
        return False
    r_raw, s_raw = signature[:32], signature[32:]
    s = int.from_bytes(s_raw, "little")
    r_point, a_point = _decode_point(r_raw), _decode_point(public)
    if s >= _L or r_point is None or a_point is None or _BASE is None:
        return False
    digest = hashlib.sha512(r_raw + public + message).digest()
    h = int.from_bytes(digest, "little") % _L
    return _same(_times(s, _BASE), _add(r_point, _times(h, a_point)))


def _b64(text: bytes, what: str) -> bytes:
    try:
        return base64.b64decode(text.strip(), validate=True)
    except ValueError:
        raise Stop(f"The release's {what} is damaged.") from None


def check_signature(data: bytes, signature: bytes, key_line: str) -> None:
    """A minisign signature of `data` by `key_line`, or Stop. As checker/packs/signing.py checks
    one, trusted comment included, without its dependency on the release being checked."""
    key = base64.b64decode(key_line, validate=True)
    if len(key) != 42 or key[:2] != b"Ed":
        raise Stop("This installer's key is damaged. Download it again.")
    if len(signature) > MAX_SIGNATURE_BYTES:
        raise Stop("The release's signature file is too large.")
    lines = [line.rstrip(b"\r") for line in signature.split(b"\n")]
    if lines and lines[-1] == b"":
        lines = lines[:-1]
    if (
        len(lines) != 4
        or not lines[0].startswith(b"untrusted comment:")
        or not lines[2].startswith(b"trusted comment: ")
    ):
        raise Stop("The release's signature file isn't in the right form.")
    blob = _b64(lines[1], "signature")
    whole = _b64(lines[3], "signature")
    comment = lines[2][len(b"trusted comment: ") :]
    if len(blob) != 74 or blob[:2] != b"ED" or len(whole) != 64 or len(comment) > MAX_COMMENT:
        raise Stop("The release's signature file isn't in the right form.")
    try:
        comment.decode("utf-8")
    except UnicodeDecodeError:  # as the tool's own check has it
        raise Stop("The release's signature file isn't in the right form.") from None
    if blob[2:10] != key[2:10]:
        raise Stop("This release wasn't signed with the release key. It wasn't installed.")
    prehashed = hashlib.blake2b(data, digest_size=64).digest()
    if not ed25519_good(key[10:], prehashed, blob[10:]):
        raise Stop("The release's signature doesn't match. It wasn't installed.")
    if not ed25519_good(key[10:], blob[10:] + comment, whole):
        raise Stop("The release's signature has been altered. It wasn't installed.")


class Listed(NamedTuple):
    sha256: str
    size: int


def read_manifest(data: bytes, version: str) -> dict:
    """What the signed list says, once its signature has been checked. Only what this needs is
    looked at closely: the signature already says who wrote it."""
    if len(data) > MAX_MANIFEST_BYTES:
        raise Stop("The release's list of files is too large.")
    try:
        manifest = json.loads(data)
    except (ValueError, RecursionError):  # RecursionError: nested too deeply
        raise Stop("The release's list of files can't be read.") from None
    if not isinstance(manifest, dict) or manifest.get("schema") != 1:
        raise Stop("This release's format is one this installer can't read. Get a newer installer.")
    if manifest.get("version") != version:
        raise Stop(
            f"This is an installer for version {version}, and it was offered version"
            f" {manifest.get('version')}. It wasn't installed."
        )
    files = manifest.get("files")
    if not isinstance(files, dict):
        raise Stop("The release's list of files can't be read.")
    listed = {}
    for name, entry in files.items():
        if not _FILE_NAME.fullmatch(name) or not isinstance(entry, dict):
            raise Stop("The release's list of files can't be read.")
        sha256, size = entry.get("sha256"), entry.get("size")
        size_good = isinstance(size, int) and not isinstance(size, bool)
        if not (isinstance(sha256, str) and _SHA256.fullmatch(sha256) and size_good):
            raise Stop("The release's list of files can't be read.")
        if not 0 <= size <= MAX_FILE_BYTES:
            raise Stop(f"The release says {name} is an impossible size.")
        listed[name] = Listed(sha256, size)
    for needed in (wheel_name(version), REQUIREMENTS):
        if needed not in listed:
            raise Stop(f"The release doesn't list {needed}.")
    return listed


def wheel_name(version: str) -> str:
    return f"checker-{version}-py3-none-any.whl"


# --- Getting the release -------------------------------------------------------------------------


def tls_client(verify: bool = True) -> ssl.SSLContext:
    """TLS 1.2 or newer whatever the Python: 3.9's own defaults leave older versions to the
    system's settings. A system that already asks for more keeps its stricter minimum."""
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if context.minimum_version < ssl.TLSVersion.TLSv1_2:
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    """GitHub's downloads redirect. urllib would follow one to plain HTTP too: this won't."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise Stop(f"Refusing to download over an unprotected connection: {newurl[:200]}")
        fp.close()  # urllib would read the redirect's own body first, however long
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _read_url(url: str, limit: int) -> bytes:
    if not url.startswith("https://"):
        raise Stop(f"Refusing to download over an unprotected connection: {url}")
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=tls_client()), _HttpsOnly()
    )
    try:
        with opener.open(url, timeout=60) as answer:
            data = answer.read(limit + 1)
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        OSError,
        ValueError,  # a redirect to something that isn't an address
        OverflowError,  # or, on Python 3.9, to an impossible port
    ) as exc:
        why = " ".join(plain_text(str(exc)).split())[:300]
        raise Stop(f"Couldn't download {url}: {why}. Check this machine's internet.") from None
    if len(data) > limit:
        raise Stop(f"{url} is larger than it should be.")
    return data


def _read_local(path: Path, limit: int) -> bytes:
    try:
        with path.open("rb") as source:
            data = source.read(limit + 1)
    except OSError as exc:
        raise Stop(f"Couldn't read {path}: {exc}") from None
    if len(data) > limit:
        raise Stop(f"{path} is larger than it should be.")
    return data


def fetcher(source: Optional[Path], version: str) -> Callable[[str, int], bytes]:
    if source is not None:
        return lambda name, limit: _read_local(source / name, limit)
    return lambda name, limit: _read_url(f"{DOWNLOADS}/v{version}/{name}", limit)


def get_release(
    fetch: Callable[[str, int], bytes], version: str, key_line: str, into: Path
) -> dict:
    """Into a private folder, nothing kept that hasn't been checked: first the signature, then each
    file against the hash in what was signed."""
    data = fetch(MANIFEST, MAX_MANIFEST_BYTES)
    signature = fetch(SIGNATURE, MAX_SIGNATURE_BYTES)
    check_signature(data, signature, key_line)
    listed = read_manifest(data, version)
    for name, entry in listed.items():
        content = fetch(name, entry.size)
        if len(content) != entry.size or hashlib.sha256(content).hexdigest() != entry.sha256:
            raise Stop(f"{name} isn't the file that was signed. It wasn't installed.")
        (into / name).write_bytes(content)
    # The signed manifest goes with the installed version, as the record of what it is.
    (into / MANIFEST).write_bytes(data)
    (into / SIGNATURE).write_bytes(signature)
    return listed


# --- This machine --------------------------------------------------------------------------------


class System(NamedTuple):
    name: str
    python: str  # the command for a Python this tool can run on
    packages: tuple
    install: tuple  # the command that installs packages
    # Someone's own computer (Omarchy), not a machine of the tool's own: the Arch and Omarchy plan,
    # decision 5. No web address, and the firewall, updates, SSH and sleep are left as they are.
    personal: bool = False


_PANGO_APT = ("libpango-1.0-0", "libpangoft2-1.0-0", "libharfbuzz-subset0")
_APT = ("apt-get", "install", "-y", "-qq")
APT_WAIT_SECONDS = 300
_DNF = ("dnf", "install", "-y", "-q")
# Only what isn't there yet (pacman -T lists it), and nothing else upgraded: Omarchy updates itself
# through its own command, and its pacman hook refuses a full upgrade any other way.
_PACMAN = ("pacman", "-S", "--needed", "--noconfirm")
OMARCHY = System(
    "Omarchy",
    "python3",
    ("python", "iproute2", "gnupg", "pango", "harfbuzz"),
    _PACMAN,
    personal=True,
)
SYSTEMS = {
    ("ubuntu", "24.04"): System(
        "Ubuntu 24.04",
        "python3",
        (
            "python3-venv",
            "iproute2",
            "gpgv",  # checks the distribution's signatures (#189)
            "ufw",
            "unattended-upgrades",
            "update-notifier-common",
            *_PANGO_APT,
        ),
        _APT,
    ),
    ("ubuntu", "26.04"): System(
        "Ubuntu 26.04",
        "python3",
        (
            "python3-venv",
            "iproute2",
            "gpgv",  # checks the distribution's signatures (#189)
            "ufw",
            "unattended-upgrades",
            "update-notifier-common",
            *_PANGO_APT,
        ),
        _APT,
    ),
    ("rocky", "9"): System(
        "Rocky Linux 9",
        "python3.12",
        (
            "python3.12",
            "iproute",
            "gnupg2",  # gpgv: checks the distribution's signatures (#189)
            "firewalld",
            "dnf-automatic",
            "dnf-plugins-core",
            "pango",
            "harfbuzz",
        ),
        _DNF,
    ),
    ("rocky", "10"): System(
        "Rocky Linux 10",
        "python3",
        (
            "iproute",
            "gnupg2",  # gpgv: checks the distribution's signatures (#189)
            "firewalld",
            "dnf-automatic",
            "dnf-plugins-core",
            "pango",
            "harfbuzz",
        ),
        _DNF,
    ),
}


def os_release(text: str) -> dict:
    found = {}
    for line in text.splitlines():
        match = re.fullmatch(r"([A-Z_]+)=\"?([^\"]*)\"?", line.strip())
        if match:
            found[match.group(1)] = match.group(2)
    return found


def which_system(text: str) -> System:
    release = os_release(text)
    distribution = release.get("ID", "")
    version = release.get("VERSION_ID", "")
    if distribution == "omarchy":
        return OMARCHY  # each release is Arch as it is then: no version to tell apart
    if distribution == "rocky":
        version = version.split(".")[0]
    system = SYSTEMS.get((distribution, version))
    if system is None:
        shown = release.get("PRETTY_NAME") or "this system"
        raise Stop(
            f"Compromise Checker can only be installed on Ubuntu 24.04 or 26.04, Rocky Linux 9 or"
            f" 10, or Omarchy, and this is {shown}. Close relatives of those aren't supported yet."
            " Nothing has been changed."
        )
    return system


class Sign(NamedTuple):
    what: str
    matters: str


def _listeners(ss_output: str) -> list:
    """(address, port, program) for each listening TCP socket in `ss -Hltnp`. A name that starts
    with "(" is systemd about to start a program, a login prompt say, which can wait some seconds
    after a boot: until then it has systemd's own sockets open, so it's passed over when anything
    else has them."""
    found = []
    for line in ss_output.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        address, _, port = parts[3].rpartition(":")
        programs = re.findall(r'\("([^"]+)",pid=', line)
        program = next((p for p in programs if not p.startswith("(")), (programs or ["unknown"])[0])
        found.append((address.strip("[]"), port, program))
    return found


def _loopback(address: str) -> bool:
    return address.startswith("127.") or address == "::1"


def holders(ss_output: str, port: int) -> set:
    """The process numbers listening on `port`."""
    found = set()
    for line in ss_output.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[3].rpartition(":")[2] == str(port):
            found.update(int(number) for number in re.findall(r"pid=(\d+)", line))
    return found


def port_in_use(ss_output: str, port: int) -> Optional[str]:
    """Which program holds `port`, on any address this tool would need."""
    for address, held, program in _listeners(ss_output):
        if held == str(port) and (_loopback(address) or address in ("0.0.0.0", "*", "::")):  # noqa: S104
            return program
    return None


def signs_of_use(
    ss_output: str, passwd: str, invoker: Optional[str], ours: frozenset = frozenset()
) -> list:
    """What suggests this machine does something else. Things only reachable from the machine
    itself, and the SSH that's probably how the person got here, aren't counted. Nor is the person,
    or an account a cloud provider makes. It's a nudge and not a guarantee: only TCP is looked at,
    since a normal desktop has UDP open anyway, and only accounts in /etc/passwd."""
    signs = []
    seen = set()
    for address, port, program in _listeners(ss_output):
        if _loopback(address) or program == "sshd" or (program, port) in _ON_A_NEW_SYSTEM:
            continue
        if (program, port) in ours:  # left by an earlier run of this installer
            continue
        if (program, port) in seen:  # the same thing on IPv4 and IPv6
            continue
        seen.add((program, port))
        signs.append(
            Sign(
                f"{program} is accepting connections on port {port}",
                "If other people use it, they could be cut off once this machine is locked down,"
                " and a problem in it could expose this tool's keys.",
            )
        )
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, uid, shell = parts[0], parts[2], parts[6]
        if not uid.isdigit() or int(uid) < 1000 or name == invoker or name in _PLAIN_ACCOUNTS:
            continue
        if shell.rsplit("/", 1)[-1] in _NO_LOGIN:
            continue
        signs.append(
            Sign(
                f"{name} has an account that can log in",
                "Anyone else who can log in here may be able to reach the keys this tool holds.",
            )
        )
    return signs


# What a system has listening for UDP by itself, for its own address, names and clock.
_UDP_OF_THE_SYSTEM = {
    "dhclient",
    "dhcpcd",
    "NetworkManager",
    "systemd-network",
    "systemd-resolve",
    "systemd-timesyn",
    "chronyd",
    "avahi-daemon",
    "cups-browsed",
    "rpcbind",
    "rpc.statd",
}


def udp_signs(ss_udp: str) -> list:
    """What other machines may reach over UDP, from `ss -Hlunp`: a VPN such as WireGuard, which
    shows no program because it's in the kernel, among them. The firewall would cut it off."""
    signs = []
    seen = set()
    for address, port, program in _listeners(ss_udp):
        if _loopback(address.split("%")[0]) or program in _UDP_OF_THE_SYSTEM:
            continue
        if (program, port) in seen:
            continue
        seen.add((program, port))
        shown = (
            "something in the kernel, such as a WireGuard VPN," if program == "unknown" else program
        )
        signs.append(
            Sign(
                f"{shown} is taking UDP on port {port}",
                "The firewall this installer turns on would stop other machines reaching it, so"
                " anyone using it would be cut off, and you too if you're connected through it.",
            )
        )
    return signs


def _run(*command: str, check: bool = True, **more) -> subprocess.CompletedProcess:
    """From a folder of no consequence: Python looks for code in the current one too."""
    more.setdefault("cwd", "/")
    done = subprocess.run(  # noqa: S603
        command, check=False, text=True, errors="replace", capture_output=True, **more
    )
    if check and done.returncode:
        raise Stop(
            f"This step failed: {' '.join(command)}\n{done.stdout}{done.stderr}\n"
            "The machine may be part way through the install. Run this installer again to continue."
        )
    return done


def web_unit(uid: int, public_address: Optional[str] = None) -> str:
    """The web interface, as the tool's own account, able to write only to the tool's own folder.
    The running user manager is what its Check every day page sets the daily timer with. That's
    why people's homes are closed off by name: ProtectHome would hide /run/user too. With a public
    address it still listens only on this machine, and Apache stands in front of it."""
    # Through the link's own Python, not the `checker` script, whose first line names the version's
    # Python: so what the running tool starts, such as the daily timer, follows the link to a newer
    # version instead of staying with this one.
    command = f"{PROGRAM}/current/bin/python -P -m checker web"
    if public_address:
        command += f" --public-url {public_address}"
    return f"""[Unit]
Description=Compromise Checker web interface
After=network.target user@{uid}.service
Wants=user@{uid}.service

[Service]
User={ACCOUNT}
Group={ACCOUNT}
Environment=CHECKER_HOME={DATA}
Environment=XDG_RUNTIME_DIR=/run/user/{uid}
UMask=0077
ExecStart={command}
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths={ACCOUNT_HOME}
InaccessiblePaths=-/home -/root
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes

[Install]
WantedBy=multi-user.target
"""


def link_command(address: str = ADDRESS) -> str:
    """Shows a new first-setup link. Any before it stops working, so only the newest one is live."""
    return f"""#!/bin/sh
if [ "$(id -u)" != 0 ]; then
    echo "Run this with sudo: sudo {LINK_COMMAND}" >&2
    exit 1
fi
cd / || exit 1
# In a session of its own, without this terminal, so what runs as the tool's account can't type
# into it or read from it. What it printed is shown afterwards, as plain text and nothing else.
out=$(setsid --wait runuser -u {ACCOUNT} -- env CHECKER_HOME={DATA} \\
    {PROGRAM}/current/bin/checker web-setup-link --address {address} < /dev/null 2>&1)
code=$?
printf '%s\\n' "$out" | tr -cd '[:print:]\\n'
exit $code
"""


def say(text: str) -> None:
    print(text, flush=True)


def installed() -> bool:
    return FINISHED.exists()


def ask_about_use(signs: list, answer: Callable[[], str]) -> None:
    say("\nThis machine looks like it's already being used for something else:\n")
    for sign in signs:
        say(f"  - {sign.what}.\n    {sign.matters}")
    say(
        "\nCompromise Checker holds keys that act as an administrator on every server it checks,"
        "\nso it should have a machine to itself. This run hasn't changed anything."
        f"\n\nTo go ahead anyway, type exactly: {GO_AHEAD}\nTo stop, press Enter.\n"
    )
    try:
        typed = answer()
    except (EOFError, KeyboardInterrupt):
        typed = ""
    if typed.strip() != GO_AHEAD:
        raise Stop("Stopped. This run changed nothing.")


PERSONAL_NOTE = """
This is someone's own computer, not a machine kept for this tool alone. That's fine, but know what
it means:

Compromise Checker holds keys that act as an administrator on every server you add to it. They are
kept in a system account of the tool's own, which programs running as you can't read; anyone or
anything that gets administrator rights on this computer can. If this computer is lost, stolen or
taken over, treat those servers' keys as lost too, and change them.

What helps:
  - Disk encryption, so a lost or stolen computer doesn't give the keys away. Omarchy's installer
    sets it up; a computer set up another way may not have it.
  - A screen lock whenever you step away.
  - Keeping it updated (omarchy-update), and not running programs you don't trust.

The tool only answers in a browser on this computer, and this installer leaves the firewall,
updates, SSH and sleep as they are. A daily check that falls due while the computer is asleep or
off runs when it's back."""


def personal_refusals(
    new_machine: bool, web: Optional["Web"], lockdown: Optional["Choices"], console_notice: bool
) -> list:
    """The options that only mean something on a machine of the tool's own."""
    refused = []
    if new_machine:
        refused.append("--new-machine")
    if web is not None:
        refused.append("--web-address")
    if lockdown is not None:
        refused.append("the SSH options")
    if console_notice:
        refused.append("--console-notice")
    return refused


def confirm_personal(answer: Optional[Callable[[], str]]) -> None:
    """In place of the check for other use, on someone's own computer: what holding the keys here
    means, and a yes to go on. Nobody here to say it: stopped."""
    if answer is None:
        raise Stop(
            "This is someone's own computer, and the install needs a yes from them first. Run it"
            " in a terminal. This run changed nothing."
        )
    say(PERSONAL_NOTE)
    if not _yes(answer, "\nInstall Compromise Checker on this computer? Type yes or no."):
        raise Stop("Stopped. This run changed nothing.")


def missing_packages(listed: str) -> tuple:
    """`pacman -T`'s answer: each package it lists isn't installed."""
    return tuple(line.strip() for line in listed.splitlines() if line.strip())


def _install_pacman(system: System, answer: Callable[[], str]) -> None:
    """Shown first, and only run on a yes (decision 5): it's someone's own computer."""
    found = _run("pacman", "-T", *system.packages, check=False)
    if found.returncode not in (0, 127):  # 127: some are missing, and listed
        raise Stop(f"pacman couldn't say what's installed: {found.stderr.strip()}")
    missing = missing_packages(found.stdout)
    if not missing:
        say(f"What the tool needs from {system.name}'s packages is already installed.")
        return
    command = " ".join((*system.install, *missing))
    say(f"\nThe tool needs these packages, which aren't installed yet: {', '.join(missing)}")
    say(f"This installs them, and changes nothing else:\n\n  {command}")
    if not _yes(answer, "\nRun it? Type yes or no."):
        raise Stop("Stopped before installing anything. This run changed nothing.")
    _run(*system.install, *missing)


def run_apt(command: tuple, env: dict, seconds: float = APT_WAIT_SECONDS) -> None:
    """A new machine's own updates often hold apt's locks for its first minutes. apt's own option
    for waiting only covers one of them, so this waits for all of them."""
    deadline = time.monotonic() + seconds
    while True:
        done = _run(*command, check=False, env={**env, "LC_ALL": "C"})  # so it's in English here
        if done.returncode == 0:
            return
        if "Could not get lock" not in done.stderr or time.monotonic() > deadline:
            _run(*command, env={**env, "LC_ALL": "C"})  # says what went wrong, if it still does
            return
        time.sleep(10)


def _install_packages(system: System, more: tuple = ()) -> None:
    say(f"Installing what the tool needs from {system.name}'s own packages.")
    if system.install is _APT:
        env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
        run_apt(("apt-get", "update", "-qq"), env)
        run_apt((*system.install, *system.packages, *more), env)
    else:
        _run(*system.install, *system.packages, *more)


def account_problem(uid: int, home: str, shell: str) -> Optional[str]:
    """An account by this name that this installer didn't make would be handed the tool's keys, so
    it has to look just like one it did."""
    if uid == 0:
        return "it's an administrator"
    if home != str(ACCOUNT_HOME):
        return f"its home is {home}, not {ACCOUNT_HOME}"
    if shell.rsplit("/", 1)[-1] not in _NO_LOGIN:
        return f"it can log in, with {shell}"
    return None


def _make_account() -> int:
    try:
        found = pwd.getpwnam(ACCOUNT)
    except KeyError:
        found = None
    if found is not None:
        problem = account_problem(found.pw_uid, found.pw_dir, found.pw_shell)
        if problem:
            raise Stop(
                f"There's already an account called {ACCOUNT}, and {problem}. This tool's keys"
                " shouldn't be handed to it, so the install has stopped. Please look at it."
            )
        return found.pw_uid
    say(f"Making an account for the tool, {ACCOUNT}, that nobody can log in to.")
    _run(
        "useradd",
        "--system",
        "--user-group",
        "--home-dir",
        str(ACCOUNT_HOME),
        "--no-create-home",
        "--shell",
        "/usr/sbin/nologin",
        "--comment",
        "Compromise Checker",
        ACCOUNT,
    )
    return pwd.getpwnam(ACCOUNT).pw_uid


def _own_folder(folder: Path, uid: int, gid: int) -> None:
    """The tool's account could have changed what's here if an earlier install got that far, and
    this runs as root: a link would hand over whatever it points to."""
    try:
        folder.mkdir(mode=0o700, exist_ok=True)
        opened = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except (OSError, FileExistsError):
        raise Stop(
            f"{folder} isn't a plain folder, so it's been left alone. Please look at it."
        ) from None
    try:
        os.fchown(opened, uid, gid)
        os.fchmod(opened, 0o700)
    finally:
        os.close(opened)


def _make_folders() -> None:
    account = pwd.getpwnam(ACCOUNT)
    for folder in (ACCOUNT_HOME, DATA):
        _own_folder(folder, account.pw_uid, account.pw_gid)


def _install_program(system: System, version: str, staged: Path) -> None:
    say("Installing the tool and exactly the dependency versions the release lists.")
    target = PROGRAM / "versions" / version
    if target.exists():  # left by an install that didn't finish
        shutil.rmtree(target)
    target.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    python = Path("/usr/bin") / system.python  # the system's own, not one found first on the path
    if not python.exists():
        raise Stop(f"{python} isn't there after installing it. Run this installer again.")
    _run(str(python), "-I", "-m", "venv", str(target))
    pip = (str(target / "bin" / "python"), "-I", "-m", "pip", "--isolated", "--no-input")
    quiet = ("--quiet", "--no-cache-dir", "--disable-pip-version-check")
    _run(
        *pip,
        "install",
        *quiet,
        "--require-hashes",
        "--only-binary",
        ":all:",
        "-r",
        str(staged / REQUIREMENTS),
    )
    _run(*pip, "install", *quiet, "--no-deps", "--no-index", str(staged / wheel_name(version)))
    # The signed manifest stays with the version: the only record of whether it's a pre-release,
    # which decides which releases an update is offered (installation plan I.6).
    for name in (MANIFEST, SIGNATURE):
        shutil.copyfile(staged / name, target / name)
        os.chmod(target / name, 0o644)
    keep_release(staged, target / KEPT)
    link = PROGRAM / "current"
    fresh = PROGRAM / ".current.new"
    if fresh.is_symlink():
        fresh.unlink()
    fresh.symlink_to(target)
    fresh.replace(link)


def keep_release(staged: Path, kept: Path) -> None:
    """The release's files as checked (the signed manifest and every file it lists, this installer
    among them), beside the version built from them."""
    kept.mkdir(mode=0o755)
    for found in sorted(staged.iterdir()):
        if found.is_file() and not found.is_symlink():
            shutil.copyfile(found, kept / found.name)
            os.chmod(kept / found.name, 0o644)


def tool_works(program: Optional[Path] = None) -> bool:
    """Whether the installed version's own Python still starts the tool. On Omarchy, an update
    that moves Python to a new version (3.14 to 3.15) leaves it looking where nothing is."""
    program = program or PROGRAM
    python = program / "current" / "bin" / "python"
    try:
        done = _run(str(python), "-I", "-c", "import checker", check=False, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0


def running_version(program: Optional[Path] = None) -> Optional[str]:
    """The installed version, by the folder `current` leads to (as the updater names them)."""
    program = program or PROGRAM
    try:
        return Path(os.readlink(program / "current")).name
    except OSError:
        return None


def repair_step(
    there: bool, works: bool, repairing: bool, running: Optional[str], version: str
) -> Optional[str]:
    """What this run does about an installed tool: "repair" (it no longer starts, and this
    installer is for the version that's there, or a newer one, which takes its place as an update
    would: the way out when the installed version can't be built for a new Python), "other
    version" (it no longer starts, and this installer is for an older one, which mustn't run on
    the newer one's database), "works" or "absent" (for --repair), or None (go on as before)."""
    if there and not works:
        if running in (None, version) or newer(version, running):
            return "repair"
        return "other version"
    if repairing:
        return "works" if there else "absent"
    return None


def newer(version: str, than: Optional[str]) -> bool:
    """1.10.0 is newer than 1.9.0; anything that isn't a version such as 1.2.3 is newer than
    nothing."""
    try:
        return tuple(map(int, version.split("."))) > tuple(map(int, (than or "").split(".")))
    except ValueError:
        return False


def kept_installer_command(program: Optional[Path] = None) -> str:
    program = program or PROGRAM
    kept = program / "current" / KEPT
    if (kept / "install.py").is_file():
        return f"To build it again: sudo python3 -I -B {kept}/install.py --repair --from {kept}"
    return "To build it again, run the installer of the version that's installed, or the newest."


def python_hook(program: Optional[Path] = None) -> str:
    """Run by pacman after it upgrades Python: the installer kept with the running version builds
    that version again for the new Python, from its own checked files, if it no longer starts."""
    program = program or PROGRAM
    kept = program / "current" / KEPT
    # Nothing to do once the tool is taken away; pacman doesn't run Exec through a shell.
    script = f"[ -f {kept}/install.py ] || exit 0;"
    script += f" exec /usr/bin/python3 -I -B {kept}/install.py --repair --from {kept}"
    return f"""[Trigger]
Operation = Upgrade
Type = Package
Target = python

[Action]
Description = Checking that Compromise Checker still runs on the new Python...
When = PostTransaction
Exec = /usr/bin/sh -c "{script}"
"""


def menu_entry(address: str = ADDRESS) -> str:
    """In a window of its own, as Omarchy's web apps open (its launcher needs a Chromium-based
    browser, and says so); in the default browser if that doesn't work. StartupWMClass is the
    name Chromium gives that window (omarchy-webapp-window-class), so it's shown as the tool."""
    page = f"{address}/"
    host = address.split("://", 1)[1].split(":", 1)[0].lower()
    return f"""[Desktop Entry]
Version=1.0
Type=Application
Name=Compromise Checker
Comment=Check your servers for signs that they were compromised
Exec=sh -c "omarchy-launch-webapp {page} || xdg-open {page}"
Icon=compromise-checker
StartupWMClass=chrome-{host}__-Default
Terminal=false
StartupNotify=true
Categories=System;Security;
"""


def write_menu_entry() -> None:
    """The entry and its icon, the icon from the installed version's own copy."""
    found = _run(
        f"{PROGRAM}/current/bin/python",
        "-I",
        "-c",
        "import sysconfig; print(sysconfig.get_paths()['purelib'])",
    ).stdout.strip()
    icon = Path(found) / "checker" / "web" / "static" / "favicon.svg"
    for folder in (MENU_ENTRY.parent, MENU_ICON.parent):
        folder.mkdir(mode=0o755, parents=True, exist_ok=True)
    if icon.is_file():
        _write_file(MENU_ICON, icon.read_text(encoding="utf-8"), 0o644)
    _write_file(MENU_ENTRY, menu_entry(), 0o644)


def write_python_hook(hook: Path = PYTHON_HOOK) -> None:
    hook.parent.mkdir(mode=0o755, parents=True, exist_ok=True)  # pacman's, made if not there yet
    _write_file(hook, python_hook(), 0o644)


def point_current(where: str) -> None:
    """`current` leads to `where`, switched in one step."""
    fresh = PROGRAM / ".current.new"
    if fresh.is_symlink() or fresh.exists():
        fresh.unlink()
    fresh.symlink_to(where)
    fresh.replace(PROGRAM / "current")


def repair(system: System, version: str, source: Optional[Path]) -> int:
    """The version built again for the system's Python as it is now, from the release this
    installer is for (with --from, the files kept with the installed version). Until it works, the
    one there before stays where it was."""
    running = running_version()
    doing = (
        f"Installing version {version} in place of {running}"
        if running not in (None, version)
        else f"Building version {version} again"
    )
    say(
        f"Compromise Checker no longer starts with this machine's Python, which an update has"
        f" probably changed. {doing} for it."
    )
    target = PROGRAM / "versions" / version
    before = target.with_name(f".{version}.before-repair")
    if before.exists():
        # Left by a repair that stopped part way: the one whole copy. Put back before anything else
        # (its kept release is what --from may name).
        if target.exists() or target.is_symlink():
            shutil.rmtree(target)
        before.rename(target)
    link = PROGRAM / "current"
    previous = os.readlink(link) if link.is_symlink() else None  # back to it if this fails
    with tempfile.TemporaryDirectory(prefix="compromise-checker-") as work:
        staged = Path(work)
        get_release(fetcher(source, version), version, RELEASE_KEY, staged)
        if target.exists():
            target.rename(before)
        try:
            _install_program(system, version, staged)
            if not tool_works():
                raise Stop("The version built again doesn't start either.")
        except BaseException as exc:
            shutil.rmtree(target, ignore_errors=True)
            if before.exists():
                before.rename(target)
            if previous is not None and (not link.is_symlink() or os.readlink(link) != previous):
                point_current(previous)  # a newer version's failed build: the one before again
            detail = f"{exc}" if isinstance(exc, Stop) else f"{type(exc).__name__}: {exc}"
            raise Stop(
                f"Compromise Checker couldn't be built again for this Python, so it won't start"
                f" until it is. Its keys and evidence are untouched.\n{detail}\n"
                f"{kept_installer_command()}\nIf that keeps failing, a newer release may be"
                " ready for this Python: run its installer (sudo python3 -I install.py), which"
                " installs it in this one's place."
            ) from None
    shutil.rmtree(before, ignore_errors=True)
    _set_labels()
    if system.personal:
        write_python_hook()
    _note_the_machine()  # root's copy of the status script, from the version now running
    restarted = _run("systemctl", "restart", UNIT, check=False)
    if restarted.returncode:
        raise Stop(
            f"Version {version} was built again, but its service didn't start:"
            f" {restarted.stderr.strip()}\nsystemctl status {UNIT} says why."
        )
    say(f"Compromise Checker {version} runs.")
    return 0


def _write_file(path: Path, text: str, mode: int) -> None:
    """Made with its final mode from the start: some hold secrets, and a moment of being readable
    would be enough for someone watching the folder."""
    fresh = path.with_name(f".{path.name}.new")
    if fresh.exists() or fresh.is_symlink():
        fresh.unlink()
    descriptor = os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(descriptor, "w", encoding="utf-8") as out:
        out.write(text)
    os.chmod(fresh, mode)
    fresh.replace(path)


def _start_user_manager(uid: int) -> None:
    """The Check every day page sets a timer in the account's own systemd, which has to keep running
    with nobody logged in."""
    _run("loginctl", "enable-linger", ACCOUNT)
    _run("systemctl", "start", f"user@{uid}.service")


def _turn_sleep_off() -> None:
    say("Turning sleep off, so a daily check isn't missed. This machine now stays on.")
    _run("systemctl", "mask", *SLEEP_UNITS)


def port_free(port: int, host: str = "127.0.0.1") -> bool:
    """Whether something could listen here: the only way to be sure is to try."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as trial:
        trial.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            trial.bind((host, port))
        except OSError:
            return False
    return True


def _service_running(unit: str = UNIT) -> bool:
    return _run("systemctl", "is-active", unit, check=False).stdout.strip() == "active"


def _service_holds_port(port: int, unit: str = UNIT) -> bool:
    """Answering isn't enough, nor is the service looking active: it flickers between that and
    restarting when another program has the port. So it has to be its process that's listening."""
    main_pid = _run("systemctl", "show", "-p", "MainPID", "--value", unit, check=False).stdout
    if not main_pid.strip().isdigit() or int(main_pid) == 0:
        return False
    return int(main_pid) in holders(_run("ss", "-Hltnp", check=False).stdout, port)


def page_answers(address: str, headers: Optional[dict] = None) -> bool:
    """Directly, whatever proxy the environment names."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(f"{address}/login", headers=headers or {})  # noqa: S310
    try:
        with opener.open(request, timeout=5):
            return True
    except (urllib.error.URLError, http.client.HTTPException, OSError):
        return False


def _wait_for_page(
    address: str, headers: Optional[dict] = None, seconds: float = PAGE_SECONDS
) -> None:
    say("Starting the web interface.")
    deadline = time.monotonic() + seconds
    while not (page_answers(address, headers) and _service_holds_port(PORT)):
        if time.monotonic() > deadline:
            log = _run("journalctl", "-u", UNIT, "-n", "30", "--no-pager", check=False).stdout
            raise Stop(
                f"The web interface didn't start. What it said:\n{plain_text(log)}\n"
                "Run this installer again once that's dealt with."
            )
        time.sleep(2)


def plain_text(text: str) -> str:
    """What the tool's account or its log said, without anything that could steer a terminal."""
    return "".join(c for c in text if c == "\n" or (c.isprintable() and c.isascii()))


ISSUE = Path("/etc/issue")  # shown above the console's login prompt
# The same marks as checker/machine_status.py, which takes the note off once an account exists.
NOTICE_START = "# --- Compromise Checker ---"
NOTICE_END = "# --- end of the Compromise Checker note ---"


def console_notice(link: str, before: str) -> str:
    """The console's text with the first-setup link above whatever it showed: for a machine set up
    with no terminal, from Linode's form, where the console is the one place the link can appear.
    It goes once the first account exists. Any earlier note of ours is replaced."""
    start, end = before.find(NOTICE_START), before.find(NOTICE_END)
    if 0 <= start <= end:
        end += len(NOTICE_END)
        before = before[:start] + before[end:].lstrip("\n")
    note = (
        f"{NOTICE_START}\n"
        f"Compromise Checker is installed. To create the first account, open this link in a\n"
        f"browser. It works once, within an hour of being made:\n\n{link}\n\n"
        f"If the link shows on two lines, join them without a space.\n"
        f"If it has run out, log in and run: sudo {LINK_COMMAND}\n"
        f"This note goes once the first account exists.\n"
        f"{NOTICE_END}\n"
    )
    return note + before


def write_console_notice(link: str, issue: Path = ISSUE) -> None:
    try:
        before = issue.read_text(encoding="utf-8")
    except OSError:
        before = ""
    # Root's alone while the link is in it: anyone who could read the file could make the first
    # account. The login prompt runs as root and reads it fine; the status service restores 0644
    # with the note gone.
    _write_file(issue, console_notice(link, before), 0o600)
    refresh_console_prompts()


CONSOLE_GETTYS = ("serial-getty@ttyS0.service", "getty@tty1.service")  # Lish, and the screen


def idle_getty(unit: str, run=None) -> Optional[str]:
    """The main process of a login prompt that's waiting, or None when it isn't one: a prompt
    already on screen shows the old text until it's drawn again, but a session mustn't be cut."""
    run = run or _run
    pid = run("systemctl", "show", "-p", "MainPID", "--value", unit, check=False).stdout.strip()
    if not pid.isdigit() or pid == "0":
        return None
    return pid if is_agetty(pid) else None


def is_agetty(pid: str) -> bool:
    try:
        return Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip() == "agetty"
    except OSError:
        return False


def refresh_console_prompts(run=None) -> list:
    """Draw the console's login prompt again where it's only a prompt, so the note shows now. The
    prompt is looked at again the instant before, since agetty becomes login the moment someone
    types a name; what's left is a window of microseconds, in which a name just typed would have
    to be typed again."""
    run = run or _run
    refreshed = []
    for unit in CONSOLE_GETTYS:
        pid = idle_getty(unit, run)
        if pid is not None and is_agetty(pid):
            run("systemctl", "restart", unit, check=False)
            refreshed.append(unit)
    return refreshed


def new_link(address: str = ADDRESS) -> Optional[str]:
    """A new link, or None if there's already an account and so nothing to set up. Only something
    that's exactly a link to the tool's own address is passed on."""
    done = _run(str(LINK_COMMAND), check=False)
    said = done.stdout + done.stderr
    if done.returncode == 0:
        lines = done.stdout.strip().splitlines()
        if lines and re.fullmatch(re.escape(address) + r"/s/[A-Za-z0-9_-]+", lines[-1]):
            return lines[-1]
    elif "already an account" in said:
        return None
    raise Stop(
        f"The web interface is running, but a setup link couldn't be made:\n{plain_text(said)}\n"
        "Run this installer again once that's dealt with."
    )


def _set_labels() -> None:
    """Where SELinux is on, files keep the label of where they were made."""
    if shutil.which("restorecon"):
        _run("restorecon", "-R", str(PROGRAM), check=False)
        # Not all the way down the account's folder, which it can change as this runs. What it
        # makes there takes its label from these.
        paths = (ACCOUNT_HOME, DATA, LINK_COMMAND, UNIT_FILE)
        _run("restorecon", *(str(path) for path in paths), check=False)


# --- The web address route ------------------------------------------------------------------------
# Apache with its own certificate module, mod_md, all from each system's base packages, so their
# security fixes arrive with the system's own updates. HTTP/2 stays off: most of Apache's serious
# bugs lately have been there.

STAGING_CA = "https://acme-staging-v02.api.letsencrypt.org/directory"
CERTIFICATE_SECONDS = 300
DNS_WAIT_MINUTES = 30
DNS_POLL_SECONDS = 15
PROXY_SECRET = DATA / "keys" / "web-proxy-secret.txt"
PROXY_HEADER = "X-Checker-Proxy-Secret"
RELOAD = "compromise-checker-certificate-reload"
WEB_MARKER = PROGRAM / "web-address.json"  # what this installer set up for a web address
SELINUX_SWITCH = "httpd_graceful_shutdown"
_NAME = re.compile(
    r"(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
)
_SECRET = re.compile(r"[A-Za-z0-9_-]{32,}")
SHORTEST_V4, SHORTEST_V6 = 16, 48  # a range wider than this hardly limits anything


class Web(NamedTuple):
    name: str
    allowed: tuple  # address ranges as text; none means anyone
    test_certificates: bool = False

    @property
    def address(self) -> str:
        return f"https://{self.name}"


class Apache(NamedTuple):
    service: str
    packages: tuple
    config: Path
    stores: tuple  # where mod_md may keep certificates
    check: tuple  # the command that checks the settings
    store: Optional[Path] = None  # where it's told to keep them, if its default won't do
    real_store: Path = Path("/var/lib/httpd/md")  # the store's own path, links followed


APACHE_APT = Apache(
    "apache2",
    ("apache2",),
    Path("/etc/apache2/sites-available/compromise-checker.conf"),
    (Path("/var/lib/apache2/md"),),
    ("apache2ctl", "-t"),
    # Ubuntu 26.04's Apache can't write under /etc, mod_md's default.
    Path("/var/lib/apache2/md"),
    Path("/var/lib/apache2/md"),
)
APACHE_DNF = Apache(
    "httpd",
    ("httpd", "mod_ssl", "mod_md", "policycoreutils-python-utils"),
    Path("/etc/httpd/conf.d/compromise-checker.conf"),
    (Path("/etc/httpd/state/md"), Path("/etc/httpd/md")),
    ("apachectl", "-t"),
)


def apache_for(system: System) -> Apache:
    return APACHE_APT if system.install is _APT else APACHE_DNF


def web_name(text: str) -> str:
    """The name people will type, such as checker.example.org, or why it can't be one."""
    name = text.strip().lower().rstrip(".")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        raise Stop(
            "That's an address, and a certificate needs a name, such as checker.example.org."
        )
    if not _NAME.fullmatch(name):
        raise Stop(f"{text.strip()!r} isn't a web address such as checker.example.org.")
    return name


def allowed_ranges(text: str) -> tuple:
    """Addresses or ranges such as 203.0.113.10 or 203.0.113.0/24, apart by spaces or commas."""
    ranges = []
    for part in re.split(r"[\s,]+", text.strip()):
        if not part:
            continue
        try:
            network = ipaddress.ip_network(part, strict=False)
        except ValueError:
            raise Stop(f"{part!r} isn't an address or a range such as 203.0.113.0/24.") from None
        shortest = SHORTEST_V4 if network.version == 4 else SHORTEST_V6
        if network.prefixlen < shortest:
            raise Stop(f"{part} is so wide it hardly limits anything. Name a narrower range.")
        ranges.append(str(network))
    return tuple(ranges)


def global_addresses(ip_json: str) -> list:
    """This machine's own addresses that the internet can reach, from `ip -j address`."""
    try:
        interfaces = json.loads(ip_json or "[]")
    except ValueError:
        return []
    found = []
    for interface in interfaces if isinstance(interfaces, list) else []:
        for entry in interface.get("addr_info", []) if isinstance(interface, dict) else []:
            try:
                address = ipaddress.ip_address(entry.get("local", ""))
            except ValueError:
                continue
            if address.is_global and str(address) not in found:
                found.append(str(address))
    return found


def resolve(name: str) -> set:
    try:
        answers = socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return set()
    found = {ipaddress.ip_address(answer[4][0]) for answer in answers}
    # A hosts file often names the machine's own name as a loopback address: that's not DNS.
    return {str(address) for address in found if not address.is_loopback}


def hosts_file_names(text: str, name: str, loopback: bool = False) -> list:
    """Addresses this machine's own /etc/hosts gives the name, which the check above sees first:
    those elsewhere, or, with `loopback`, those on this machine itself."""
    found = []
    for line in text.splitlines():
        words = line.split("#", 1)[0].split()
        if len(words) >= 2 and name in (word.lower() for word in words[1:]):
            try:
                address = ipaddress.ip_address(words[0])
            except ValueError:
                continue
            if address.is_loopback == loopback:
                found.append(str(address))
    return found


def name_problem(name: str, found: set, ours: list) -> Optional[str]:
    """Every address the name gives has to be this machine's: Let's Encrypt may use any of them."""
    private = sorted(a for a in found if not ipaddress.ip_address(a).is_global)
    if private:
        return (
            f"{name} points to {', '.join(private)}, which can't be reached from the internet."
            " Change the DNS record to the machine's public address, then run this installer again."
        )
    elsewhere = sorted(found - set(ours))
    if elsewhere:
        return (
            f"{name} points to {', '.join(elsewhere)}, but this machine is {', '.join(ours)}."
            " Change the DNS record so it points here, then run this installer again."
        )
    return None


def wait_for_name(
    name: str,
    ours: list,
    minutes: float,
    lookup: Callable[[str], set] = resolve,
    pause: Callable[[float], None] = time.sleep,
    leads_here: Optional[Callable[[str], bool]] = None,
) -> None:
    """Some clouds give a machine only a private address and pass a public one on to it, so a name
    that leads elsewhere is tried: if a request to it arrives here, it leads here."""
    found = lookup(name)
    if not found:
        records = [
            f"  {'A' if ipaddress.ip_address(address).version == 4 else 'AAAA'} record:"
            f" {name} -> {address}"
            for address in ours
        ] or [f"  A record: {name} -> this machine's public address, as your provider shows it"]
        say(
            f"\n{name} doesn't point anywhere yet. Add this at whoever looks after your domain's"
            " DNS:\n" + "\n".join(records) + "\nWaiting for it to appear. That can take a few"
            " minutes. Press Ctrl-C to stop, and run this installer again later."
        )
        deadline = time.monotonic() + minutes * 60
        while not found:
            if time.monotonic() > deadline:
                raise Stop(
                    f"{name} still doesn't point anywhere. Once the DNS record is there, run this"
                    " installer again. This run changed nothing."
                )
            pause(DNS_POLL_SECONDS)
            found = lookup(name)
    problem = name_problem(name, found, ours)
    private = any(not ipaddress.ip_address(a).is_global for a in found)
    if problem and not private and leads_here is not None:
        if leads_here(name, set(found) - set(ours)):
            problem = None
    if problem and not ours and not private:
        problem = (
            f"{name} points to {', '.join(sorted(found))}, but nothing sent there arrives at this"
            " machine. It may be behind a router, the provider's firewall may block port 80, or an"
            " old DNS record may still be there."
        )
    if problem:
        raise Stop(f"{problem} This run changed nothing.")
    say(f"{name} leads to this machine.")


def leads_here(name: str, addresses: set, seconds: float = 10) -> bool:
    """Ask each address for a one-time page by the name, from a server on port 80 here for the
    moment. Every one has to lead here, since Let's Encrypt may use any of them. A connection that
    never says anything can't hold it up: each is handled apart, and given up on after a while."""
    asked = base64.urlsafe_b64encode(os.urandom(18)).decode()
    token = base64.urlsafe_b64encode(
        os.urandom(18)
    ).decode()  # never sent: only this machine knows it
    path = f"/.well-known/compromise-checker/{asked}"

    class Answer(http.server.BaseHTTPRequestHandler):
        timeout = 3

        def do_GET(self):  # noqa: N802
            body = token.encode() if self.path == path else b""
            self.send_response(200 if body else 404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    class BothKinds(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6
        daemon_threads = True

        def server_bind(self):
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            super().server_bind()

    class FourOnly(http.server.ThreadingHTTPServer):
        daemon_threads = True

    try:
        server = BothKinds(("::", 80), Answer)
    except OSError:
        try:
            server = FourOnly(("0.0.0.0", 80), Answer)  # noqa: S104
        except OSError:
            return False
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with _port_80_open_for_a_moment():
            return all(_page_from(address, name, path, seconds) == token for address in addresses)
    finally:
        server.shutdown()
        server.server_close()


def _page_from(address: str, name: str, path: str, seconds: float) -> str:
    connection = http.client.HTTPConnection(address, 80, timeout=seconds)
    try:
        connection.request("GET", path, headers={"Host": name})
        answer = connection.getresponse()
        return answer.read(64).decode(errors="replace") if answer.status == 200 else ""
    except (OSError, http.client.HTTPException):
        return ""
    finally:
        connection.close()


@contextlib.contextmanager
def _port_80_open_for_a_moment():
    """A firewall here would turn the request away. Opened for this check only, and closed again
    unless it was already open."""
    closing = None
    if (
        shutil.which("firewall-cmd")
        and _run("firewall-cmd", "--state", check=False).returncode == 0
    ):
        if _run("firewall-cmd", "--query-port=80/tcp", check=False).returncode != 0 and (
            _run("firewall-cmd", "--query-service=http", check=False).returncode != 0
        ):
            _run("firewall-cmd", "--add-port=80/tcp", check=False)  # not --permanent
            closing = ("firewall-cmd", "--remove-port=80/tcp")
    elif shutil.which("ufw") and "Status: active" in _ufw_status():
        if not ufw_allows_anyone(_ufw_status(), "80/tcp"):
            _run("ufw", "allow", "80/tcp", check=False)
            closing = ("ufw", "delete", "allow", "80/tcp")
    try:
        yield
    finally:
        if closing:
            _run(*closing, check=False)


def ask_route(answer: Callable[[], str]) -> Optional[Web]:
    say(
        "\nWill people use Compromise Checker from other computers? It then needs a web address"
        " of its own, such as checker.example.org, and this machine has to be reachable from the"
        " internet. Type yes or no. No keeps it to a browser on this machine."
    )
    try:
        said = answer()
    except (EOFError, KeyboardInterrupt):
        raise Stop("Stopped. This run changed nothing.") from None
    if said.strip().lower() not in ("y", "yes"):
        return None
    name = web_name(answer_with_prompt(answer, "\nThe web address, such as checker.example.org:"))
    allowed = allowed_ranges(
        answer_with_prompt(
            answer,
            "\nShould only some addresses be able to reach the page, such as your office's? Type"
            " them, apart by spaces, or press Enter for anyone. Let's Encrypt can still reach"
            " this machine, so the certificate keeps renewing.",
        )
    )
    return Web(name, allowed)


def answer_with_prompt(answer: Callable[[], str], prompt: str) -> str:
    say(prompt)
    try:
        return answer()
    except (EOFError, KeyboardInterrupt):
        raise Stop("Stopped. This run changed nothing.") from None


def apache_config(web: Web, secret: str, store: Optional[Path] = None) -> str:
    """Port 80 only redirects, apart from Let's Encrypt's checks, which mod_md answers before the
    redirect. Only Apache knows the secret it sends to the tool, so nothing else on this machine can
    pass for it."""
    if not _SECRET.fullmatch(secret):
        raise Stop("The tool's proxy secret isn't what it should be. Run this installer again.")
    who = " ".join(web.allowed) if web.allowed else ""
    access = f"Require ip {who}" if who else "Require all granted"
    host = re.escape(web.name)
    staging = f"MDCertificateAuthority {STAGING_CA}\n" if web.test_certificates else ""
    if store is not None:
        staging += f"MDStoreDir {store}\n"
    return f"""# Written by the Compromise Checker installer, and replaced when it runs again.
Protocols http/1.1
# Apache would otherwise answer TRACE itself, echoing the request's headers, the secret included.
TraceEnable Off
MDCertificateAgreement accepted
# mod_md won't go on without one. It needn't be read, and nothing personal is sent.
MDContactEmail webmaster@{web.name}
{staging}MDomain {web.name}

<VirtualHost *:80>
    ServerName {web.name}
    Protocols http/1.1
    # No access log: a setup link's path would be in it. The tool keeps none either.
    CustomLog /dev/null common
    Redirect permanent / https://{web.name}/
</VirtualHost>

<VirtualHost *:443>
    ServerName {web.name}
    Protocols http/1.1
    SSLEngine on
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    CustomLog /dev/null common
    # Refusals would otherwise name the path, and a setup link's is a secret.
    LogLevel authz_core:crit
    ProxyRequests Off
    ProxyPreserveHost On
    ProxyTimeout 300
    RequestHeader set {PROXY_HEADER} "{secret}"
    RequestHeader set X-Forwarded-Proto "https"
    ProxyPass / http://127.0.0.1:{PORT}/ disablereuse=On
    ProxyPassReverse / http://127.0.0.1:{PORT}/
    <Location />
        <RequireAll>
            # Only requests for the name: the tool would turn others away, but not if it were ever
            # started without its public address.
            Require expr "%{{HTTP_HOST}} =~ /^{host}(:443)?$/i"
            {access}
        </RequireAll>
    </Location>
</VirtualHost>
"""


def reload_units(apache: Apache, web: Optional[Web] = None) -> dict:
    """mod_md renews certificates by itself, but Apache only uses a new one once it reloads. Hourly,
    so one that arrives late is in use within the hour: until then the page doesn't work at all.
    A reload with nothing new costs next to nothing. (Watching for the file instead would need
    systemd to read Apache's files, which SELinux on Rocky 9 doesn't allow.)"""
    service = f"""[Unit]
Description=Compromise Checker: let Apache use a new certificate

[Service]
Type=oneshot
ExecStart=/usr/bin/systemctl reload {apache.service}
"""
    timer = """[Unit]
Description=Compromise Checker: let Apache use a new certificate, hourly

[Timer]
OnCalendar=hourly
RandomizedDelaySec=5min
Persistent=true

[Install]
WantedBy=timers.target
"""
    folder = Path("/etc/systemd/system")
    return {folder / f"{RELOAD}.service": service, folder / f"{RELOAD}.timer": timer}


def port_free_everywhere(port: int) -> bool:
    """Free on every address, IPv6 ones included: something could be listening on those alone."""
    if not port_free(port, "0.0.0.0"):  # noqa: S104
        return False
    try:
        trial = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    except OSError:
        return True  # no IPv6 here
    with trial:
        trial.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        trial.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        try:
            trial.bind(("::", port))
        except OSError:
            return False
    return True


def _web_ports_problem(apache: Apache) -> Optional[str]:
    """Apache on these ports is only let by if an earlier run of this installer started it: one that
    was there before belongs to someone else, and isn't taken over."""
    ours = WEB_MARKER.exists() and not read_marker().get("apache_before")
    for port in (80, 443):
        if port_free_everywhere(port):
            continue
        if not (ours and _service_holds_port(port, apache.service)):
            return f"Something else is using port {port}, which the web address needs."
    return None


def _reachable(web: Web, dns_minutes: float) -> None:
    """Before anything changes: this machine has to be on the internet, and the name has to lead
    here. Whether a firewall outside lets Let's Encrypt in only shows when it tries."""
    ours = global_addresses(_run("ip", "-j", "address", check=False).stdout)
    try:
        hosts_text = Path("/etc/hosts").read_text(encoding="utf-8")
    except OSError:
        hosts_text = ""
    given = hosts_file_names(hosts_text, web.name, loopback=True) + hosts_file_names(
        hosts_text, web.name
    )
    if given:
        raise Stop(
            f"This machine's own /etc/hosts gives {web.name} as {', '.join(given)}, so it can't"
            " see what everyone else sees for that name. Take the name off that line, then run"
            " this installer again. (A line like that often names the machine itself, and its"
            " short name can stay.) This run changed nothing."
        )
    try:
        wait_for_name(web.name, ours, dns_minutes, leads_here=leads_here)
    except Stop as exc:
        if ours:
            raise
        raise Stop(
            f"{exc} If this machine is behind a router, run this installer again and answer no,"
            " to use it from this machine only, or use a cloud server for a web address."
        ) from None


def _allow_proxy_under_selinux() -> None:
    """Apache is confined. httpd_graceful_shutdown, despite its name, is the narrowest switch that
    lets it connect out at all: only to web ports, Let's Encrypt's 443 included, and the tool's port
    becomes one of them. httpd_can_network_relay and httpd_can_network_connect allow far more."""
    if not (shutil.which("selinuxenabled") and shutil.which("semanage")):
        return
    if _run("selinuxenabled", check=False).returncode != 0:
        return
    say(f"Letting Apache, under SELinux, connect to web ports, and to the tool's port, {PORT}.")
    if "--> on" not in _run("getsebool", SELINUX_SWITCH, check=False).stdout:
        write_marker({**read_marker(), "selinux_switch": True})  # noted first, in case it stops
        _run("setsebool", "-P", SELINUX_SWITCH, "1")
    listed = _run("semanage", "port", "-l", check=False).stdout
    if re.search(rf"^http_port_t\s+tcp\s+.*\b{PORT}\b", listed, re.MULTILINE):
        return
    before = port_label(listed, PORT)
    write_marker({**read_marker(), "port_label": before or "added"})
    if before is None:
        _run("semanage", "port", "-a", "-t", "http_port_t", "-p", "tcp", str(PORT))
    else:
        _run("semanage", "port", "-m", "-t", "http_port_t", "-p", "tcp", str(PORT))


def port_label(listing: str, port: int) -> Optional[str]:
    """The type SELinux gives a TCP port by name, from `semanage port -l`, if any does."""
    for line in listing.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[1] == "tcp":
            if str(port) in [part.strip() for part in parts[2].split(",")]:
                return parts[0]
    return None


def _ufw_status() -> str:
    return _run("ufw", "status", check=False, env={**os.environ, "LC_ALL": "C"}).stdout


def read_marker() -> dict:
    try:
        found = json.loads(WEB_MARKER.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def write_marker(marker: dict) -> None:
    WEB_MARKER.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    _write_file(WEB_MARKER, json.dumps(marker) + "\n", 0o644)


def ufw_allows_anyone(status: str, port: str) -> bool:
    """A rule that lets everyone in: one limited to some addresses wouldn't let Let's Encrypt in."""
    return bool(re.search(rf"^{re.escape(port)}\s+ALLOW(?: IN)?\s+Anywhere\s*$", status, re.M))


def _note(key: str, value: str) -> None:
    """Noted before it's done, so an install that stops part way can still undo it."""
    marker = read_marker()
    marker[key] = sorted(set(marker.get(key, [])) | {value})
    write_marker(marker)


def running_zones() -> list:
    """The running firewalld's default zone, and every zone in use for an interface or for some
    source addresses."""
    zones = [_run("firewall-cmd", "--get-default-zone", check=False).stdout.strip() or "public"]
    active = _run("firewall-cmd", "--get-active-zones", check=False).stdout
    for line in active.splitlines():
        if line and not line[0].isspace():
            zone = line.split()[0]
            if zone not in zones:
                zones.append(zone)
    return zones


def _open_firewall() -> None:
    """Only a firewall that's running: one that's off, or not there, isn't turned on here. What it
    opens is noted, so taking the web address down closes only that. firewalld isn't reloaded:
    that would drop rules someone added for the running session only, SSH perhaps among them."""
    if (
        shutil.which("firewall-cmd")
        and _run("firewall-cmd", "--state", check=False).returncode == 0
    ):
        say("Opening ports 80 and 443 in the firewall.")
        for zone in running_zones():  # each zone people could come in through
            here = ("firewall-cmd", f"--zone={zone}")
            for service in ("http", "https"):
                if _run(*here, f"--query-service={service}", check=False).returncode != 0:
                    _note("firewalld_runtime", f"{zone}:{service}")
                    _run(*here, f"--add-service={service}")
                permanent = _run(*here, "--permanent", f"--query-service={service}", check=False)
                if permanent.returncode != 0:
                    _note("firewalld_permanent", f"{zone}:{service}")
                    _run(*here, "--permanent", f"--add-service={service}")
    elif shutil.which("ufw") and "Status: active" in _ufw_status():
        say("Opening ports 80 and 443 in the firewall.")
        status = _ufw_status()
        for port in ("80/tcp", "443/tcp"):
            if not ufw_allows_anyone(status, port):
                _note("ufw", port)
                _run("ufw", "allow", port)


# Locking the machine down (installation plan, I.4). Every change is said as it's made.

# What a new system's own firewall lets in that this machine has no use for. Anything else
# someone allowed is listed, not removed.
_FIREWALLD_DROPPED = ("cockpit",)
# Kept: some networks give the machine its IPv6 address through it.
_FIREWALLD_KEPT = ("ssh", "dhcpv6-client")
# The web address's openings: _open_firewall makes and notes them, so they aren't listed as extras.
_WEB_OPENINGS = ("http", "https", "80/tcp", "443/tcp")
# Firewalls set up some other way than ufw or firewalld, with a service of their own.
_OTHER_FIREWALLS = {
    "nftables.service": "nftables",
    "netfilter-persistent.service": "iptables",
    "iptables.service": "iptables",
}
SSH_UNITS = ("ssh.service", "sshd.service", "ssh.socket", "sshd.socket")
LOCKDOWN_MARKER = PROGRAM / "lockdown.json"  # what this installer changed to lock the machine down


def read_lockdown() -> dict:
    try:
        found = json.loads(LOCKDOWN_MARKER.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def note_lockdown(key: str, value) -> None:
    """Noted before it's done, so a later run knows it was this installer's doing."""
    marker = read_lockdown()
    marker[key] = value
    LOCKDOWN_MARKER.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    _write_file(LOCKDOWN_MARKER, json.dumps(marker, sort_keys=True) + "\n", 0o644)


def ssh_ports(ss_output: str, socket_listen: str = "") -> list:
    """The ports SSH takes connections on from other machines. systemd may hold the port for SSH
    until someone connects, which `socket_listen` (ssh.socket's and sshd.socket's Listen=) shows."""
    held_for_ssh = set(re.findall(r":(\d+) \(Stream\)", socket_listen))
    ports = set()
    for address, port, program in _listeners(ss_output):
        if _loopback(address):
            continue
        if program == "sshd" or (program == "systemd" and port in held_for_ssh):
            ports.add(port)
    return sorted(ports, key=int)


def ssh_active() -> bool:
    return any(
        _run("systemctl", "is-active", unit, check=False).stdout.strip() == "active"
        for unit in SSH_UNITS
    )


def running_firewall() -> Optional[str]:
    if (
        shutil.which("firewall-cmd")
        and _run("firewall-cmd", "--state", check=False).returncode == 0
    ):
        return "firewalld"
    if shutil.which("ufw") and "Status: active" in _ufw_status():
        return "ufw"
    for unit, name in _OTHER_FIREWALLS.items():
        if _run("systemctl", "is-active", unit, check=False).stdout.strip() == "active":
            return name
    return None


def firewall_is_ours(found: Optional[str]) -> bool:
    """None, or one an earlier run of this installer set up, or firewalld just as the system set it
    up: Rocky runs it from the start."""
    if found is None or read_lockdown().get("firewall") == found:
        return True
    return found == "firewalld" and firewalld_untouched()


def firewalld_untouched() -> bool:
    """Nobody has changed firewalld: no settings of its own saved in /etc/firewalld, beyond its
    main file, and nothing running that isn't saved, which stopping it would lose."""
    own = Path("/etc/firewalld")
    for folder in ("zones", "services", "policies", "ipsets", "icmptypes", "helpers"):
        try:
            if any((own / folder).iterdir()):
                return False
        except OSError:
            continue
    if (own / "direct.xml").exists():
        return False
    for query in ("--get-all-rules", "--get-all-chains", "--get-all-passthroughs"):
        direct = _run("firewall-cmd", "--direct", query, check=False)
        if direct.returncode != 0 or direct.stdout.strip():
            return False  # rules for the running firewall alone, which stopping it would lose
    for listing in ("--list-all-zones", "--list-all-policies"):
        running = _run("firewall-cmd", listing, check=False)
        saved = _run("firewall-cmd", "--permanent", listing, check=False)
        if running.returncode != 0 or saved.returncode != 0:
            return False
        if zones_without_interfaces(running.stdout) != zones_without_interfaces(saved.stdout):
            return False
    return True


def zones_without_interfaces(listing: str) -> list:
    """`--list-all-zones` without what only the running firewalld has: the interfaces
    NetworkManager hands it, and which zones are in use."""
    found = []
    for line in listing.splitlines():
        if line.strip().startswith("interfaces:"):
            continue
        found.append(re.sub(r"^(\S+) \((?:default|active|, )+\)$", r"\1", line.rstrip()))
    return found


def _ssh_rule(to: str, ports: list) -> bool:
    port = to.split(" on ")[0].split("/")[0]
    return port in ports or port in ("OpenSSH", "ssh")


def ufw_extras(status: str, ports: list) -> list:
    """What an active ufw lets in besides SSH and the web address: each rule's "To" part, once."""
    found = []
    for line in status.splitlines():
        match = re.match(
            r"^(\S+(?: on \S+)?)(?: \(v6\))?(?: on \S+)?\s+(?:ALLOW|LIMIT)(?: IN)?\s", line
        )
        if not match:
            continue
        to = match.group(1)
        if _ssh_rule(to, ports) or to.split(" on ")[0] in _WEB_OPENINGS or to in found:
            continue
        found.append(to)
    return found


def firewalld_extras(listing: str, ports: list) -> list:
    """What a firewalld zone lets in besides SSH's ports, from `--list-all`."""
    found = []
    in_rich = False
    for line in listing.splitlines():
        key, _, value = line.strip().partition(":")
        if in_rich and line.strip().startswith("rule "):  # rich rules come a line each, under it
            if "rules of its own" not in found:
                found.append("rules of its own")
            continue
        in_rich = key == "rich rules"
        if key == "target" and value.strip().upper() == "ACCEPT":
            found.append("everything, through a zone whose target is ACCEPT")
        elif key == "services":
            kept = _FIREWALLD_KEPT if "22" in ports else ("dhcpv6-client",)
            found += [
                name for name in value.split() if name not in kept and name not in _WEB_OPENINGS
            ]
        elif key == "ports":
            ours = {f"{p}/tcp" for p in ports} | set(_WEB_OPENINGS)
            found += [port for port in value.split() if port not in ours]
        elif key == "rich rules" and value.strip() and "rules of its own" not in found:
            found.append("rules of its own")
    return found


def _ssh_listen() -> str:
    command = ("systemctl", "show", "-p", "Listen", "--value", "ssh.socket", "sshd.socket")
    return _run(*command, check=False).stdout


def ufw_saved_rules(added: str) -> bool:
    """Whether `ufw show added` lists rules saved while it was off."""
    lines = [line for line in added.splitlines()[1:] if line.strip()]
    return bool(lines) and lines != ["(None)"]


def _set_up_ufw(ports: list, limit: Optional[bool]) -> list:
    """Rules saved while ufw was off come back with it, and the first rule that matches wins. ufw
    won't add a rule that differs from a saved one only in what it does, so any saved rule for an
    SSH port goes, and SSH's own goes in front of the rest, for IPv4 and IPv6 alike."""
    say("Setting up the firewall, ufw, to let nothing in but SSH.")
    added = _run("ufw", "show", "added", check=False).stdout
    if ufw_saved_rules(added):
        say(
            "It has rules saved from before, which come back with it. Any for SSH's port are"
            " replaced, and SSH's own goes in front of the rest."
        )
    _run("ufw", "default", "deny", "incoming")
    _run("ufw", "default", "allow", "outgoing")
    for port in ports:
        if limit is None:  # not asked this time: as an earlier run left it
            wanted = "limit" if re.search(rf"\bufw limit {port}/tcp\b", added) else "allow"
        else:
            wanted = "limit" if limit else "allow"
        for action in ("deny", "reject", "allow", "limit"):
            if action != wanted:
                _run("ufw", "--force", "delete", action, f"{port}/tcp", check=False)
            _run("ufw", "--force", "delete", action, port, check=False)
        _run("ufw", "prepend", wanted, f"{port}/tcp")
    _run("ufw", "--force", "enable")
    return ufw_extras(_ufw_status(), ports)


def _firewalld_zones(offline: tuple) -> list:
    """The default zone, and the zone of each interface other than lo, whether firewalld or
    NetworkManager sets it: SSH could arrive through any of them."""
    zones = [_run(*offline, "--get-default-zone").stdout.strip() or "public"]
    try:
        interfaces = sorted(path.name for path in Path("/sys/class/net").iterdir())
    except OSError:
        interfaces = []
    for interface in interfaces:
        if interface == "lo":
            continue
        done = _run(*offline, f"--get-zone-of-interface={interface}", check=False)
        if done.returncode == 0 and done.stdout.strip():
            zones.append(done.stdout.strip())
    if shutil.which("nmcli"):
        active = _run("nmcli", "-g", "UUID", "connection", "show", "--active", check=False)
        for uuid in active.stdout.split():
            zone = _run("nmcli", "-g", "connection.zone", "connection", "show", uuid, check=False)
            if zone.returncode == 0 and zone.stdout.strip():
                zones.append(zone.stdout.strip())
    known = _run(*offline, "--get-zones", check=False).stdout.split()
    for zone in known:  # a zone for some source addresses: SSH could come from one of them
        sources = _run(*offline, f"--zone={zone}", "--list-sources", check=False)
        if sources.returncode == 0 and sources.stdout.strip():
            zones.append(zone)
    if known:
        zones = [zone for zone in zones if zone in known]  # NetworkManager can name one that isn't
    return sorted(set(zones), key=zones.index)


def _set_up_firewalld(ports: list) -> list:
    """Its saved settings are changed before it starts, so nothing it starts with can cut off SSH
    on a port other than 22, or through an interface with a zone of its own."""
    say("Setting up the firewall, firewalld, to let nothing in but SSH.")
    if _run("firewall-cmd", "--state", check=False).returncode == 0:
        # an earlier run's, already started: its saved settings can't be changed offline now
        _run("systemctl", "stop", "firewalld")
    zones = _firewalld_zones(("firewall-offline-cmd",))
    for zone in zones:
        offline = ("firewall-offline-cmd", f"--zone={zone}")
        for service in _FIREWALLD_DROPPED:
            if _run(*offline, f"--query-service={service}", check=False).returncode == 0:
                say(f"Closing {service}, which this system lets in at first.")
                # --remove-service is lokkit's, which firewall-offline-cmd refuses with a zone
                _run(*offline, f"--remove-service-from-zone={service}")
        if "22" not in ports and _run(*offline, "--query-service=ssh", check=False).returncode == 0:
            _run(*offline, "--remove-service-from-zone=ssh")  # nothing listens on 22 for it
        for port in ports:
            if port == "22":
                if _run(*offline, "--query-service=ssh", check=False).returncode != 0:
                    _run(*offline, "--add-service=ssh")
            elif _run(*offline, f"--query-port={port}/tcp", check=False).returncode != 0:
                _run(*offline, f"--add-port={port}/tcp")
    _run("systemctl", "enable", "--now", "firewalld")
    extras: list = []
    for zone in zones:
        listing = _run("firewall-cmd", f"--zone={zone}", "--list-all").stdout
        extras += [extra for extra in firewalld_extras(listing, ports) if extra not in extras]
    return extras


def set_up_firewall(system: System, limit: Optional[bool] = False) -> bool:
    """A firewall letting in only SSH (and, later, the web address's two ports). One that's already
    running is someone's, unless an earlier run of this installer set it up: its rules are kept as
    they are, and what else it lets in is listed. `limit` makes a new ufw hold off an address that
    keeps opening SSH connections. Returns whether it does."""
    ports = ssh_ports(_run("ss", "-Hltnp", check=False).stdout, _ssh_listen())
    limited = False
    found = running_firewall()
    mine = "ufw" if system.install is _APT else "firewalld"
    if found and firewall_is_ours(found):
        if read_lockdown().get("firewall") != found:
            say(
                f"{found} is running just as the system set it up, so it's set up for this machine."
            )
        found = None  # the system's, or an earlier run's that didn't finish: set up the same again
    if found:
        say(f"A firewall, {found}, is already running here. Its rules are kept as they are.")
        if found == "ufw":
            extras = ufw_extras(_ufw_status(), ports)
        elif found == "firewalld":
            extras = []
            for zone in running_zones():
                listing = _run("firewall-cmd", f"--zone={zone}", "--list-all").stdout
                extras += [each for each in firewalld_extras(listing, ports) if each not in extras]
        else:
            extras = []
    elif not ports and ssh_active():
        say(
            "SSH is running, but which port it listens on couldn't be found, so no firewall was"
            " turned on: it could have cut SSH off. Turn one on yourself once you know the port."
        )
        return False
    elif mine == "ufw":
        note_lockdown("firewall", "ufw")
        extras = _set_up_ufw(ports, limit)
        limited = bool(limit) and bool(ports)
    else:
        note_lockdown("firewall", "firewalld")
        extras = _set_up_firewalld(ports)
    if ports:
        say(f"SSH can still be reached, on port {', '.join(ports)}.")
    else:
        say(
            "SSH isn't running here, so the firewall lets nothing in for it. If you turn SSH on"
            " later, let its port in through the firewall as well."
        )
    if extras:
        say(
            f"The firewall also lets in: {', '.join(extras)}. Close what this machine doesn't need."
        )
    return limited


APT_UPDATES = Path("/etc/apt/apt.conf.d/52compromise-checker-updates")
DNF_UPDATES = Path("/etc/dnf/automatic-compromise-checker.conf")
DNF_TIMER = "dnf-automatic-install.timer"
DNF_DROP_IN = Path("/etc/systemd/system/dnf-automatic-install.service.d/compromise-checker.conf")

# apt reads its files in order and the last one wins, so this comes after Ubuntu's 20auto-upgrades.
# Which updates are installed stays Ubuntu's own choice: the security ones.
APT_UPDATES_TEXT = """\
// Compromise Checker's installer: install security updates every day (installation plan, I.4).
APT::Periodic::Enable "1";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
"""

# Its own file, so Rocky's automatic.conf stays as the package left it.
DNF_UPDATES_TEXT = """\
# Compromise Checker's installer: install security updates every day (installation plan, I.4).
# The machine isn't restarted: the web page says when an update needs that.
[commands]
upgrade_type = security
download_updates = yes
apply_updates = yes

[emitters]
emit_via = stdio
"""

DNF_DROP_IN_TEXT = f"""\
# Compromise Checker's installer: the security updates only, from its own settings.
[Service]
ExecStart=
ExecStart=/usr/bin/dnf-automatic {DNF_UPDATES} --timer --installupdates
"""


def apt_value(dump: str, name: str) -> Optional[str]:
    """One setting from `apt-config dump`."""
    match = re.search(rf'^{re.escape(name)} "([^"]*)";$', dump, re.M)
    return match.group(1) if match else None


def apt_updates_on(dump: str) -> bool:
    """Both settings on, and apt's own switch for all of its daily work, which is on unless set."""
    if apt_value(dump, "APT::Periodic::Enable") in ("0", ""):
        return False
    return all(
        apt_value(dump, f"APT::Periodic::{name}") not in (None, "0", "")
        for name in ("Update-Package-Lists", "Unattended-Upgrade")
    )


def _apt_dump() -> str:
    return _run("apt-config", "dump", check=False, env={**os.environ, "LC_ALL": "C"}).stdout


def _turn_updates_on_apt() -> None:
    if apt_updates_on(_apt_dump()):
        say("Security updates already install by themselves here.")
    else:
        say("Turning on automatic security updates, which Ubuntu installs every day.")
        _write_file(APT_UPDATES, APT_UPDATES_TEXT, 0o644)
        if not apt_updates_on(_apt_dump()):
            raise Stop(
                "Automatic security updates didn't turn on, so something else here turns them"
                " off. Look in /etc/apt/apt.conf.d, then run this installer again."
            )
    _run("systemctl", "enable", "--now", "apt-daily.timer", "apt-daily-upgrade.timer")
    reboot = apt_value(_apt_dump(), "Unattended-Upgrade::Automatic-Reboot")
    if reboot == "true":
        say("They're set to restart the machine when one needs it, which was already the case.")


def _turn_updates_on_dnf() -> None:
    enabled = _run("systemctl", "is-enabled", DNF_TIMER, check=False).stdout.strip()
    if enabled == "enabled" and not DNF_DROP_IN.exists():
        say("Updates already install by themselves here, with this machine's own settings.")
        _run("systemctl", "start", DNF_TIMER)  # enabled isn't running: it may have been stopped
        return
    say("Turning on automatic security updates, which Rocky installs every day.")
    _write_file(DNF_UPDATES, DNF_UPDATES_TEXT, 0o644)
    DNF_DROP_IN.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    _write_file(DNF_DROP_IN, DNF_DROP_IN_TEXT, 0o644)
    if shutil.which("restorecon"):
        _run("restorecon", str(DNF_UPDATES), str(DNF_DROP_IN.parent), str(DNF_DROP_IN), check=False)
    _run("systemctl", "daemon-reload")
    _run("systemctl", "enable", "--now", DNF_TIMER)


def turn_updates_on(system: System) -> None:
    """The system's own security updates, every day. The machine is never restarted for one."""
    if system.install is _APT:
        _turn_updates_on_apt()
    else:
        _turn_updates_on_dnf()


# The three changes made only with the person's permission, each behind a safety check, so nobody
# is locked out of their own machine.

SSHD_DROP_IN = Path("/etc/ssh/sshd_config.d/01-compromise-checker.conf")  # first, so it wins
SSH_LIMIT = "compromise-checker-ssh-limit"
SSH_LIMIT_UNIT = Path("/etc/systemd/system") / f"{SSH_LIMIT}.service"
SSH_LIMIT_RULES = Path("/etc/nftables") / f"{SSH_LIMIT}.nft"
SSH_LIMIT_TABLE = "compromise_checker_ssh"
_ADMIN_GROUPS = ("sudo", "admin", "wheel")
_ACCEPTED = re.compile(
    r"^Accepted (publickey|password|keyboard-interactive/pam) for (\S+) from (\S+) port \d+"
    r"(?: ssh2)?(?:: \S+ (SHA256:[A-Za-z0-9+/]+))?"
)
# What sshd's own processes are called: sshd, and from OpenSSH 9.8 sshd-session too.
_SSHD_PROCESSES = ("sshd", "sshd-session")
LIMITED = (
    "The firewall now makes an address that opens SSH connections quickly, about 6 in 30 seconds,"
    " wait before it can open more."
)


class Choices(NamedTuple):
    passwords_off: bool = False
    root_off: bool = False
    block: bool = False


class SshState(NamedTuple):
    running: bool
    settings: dict  # sshd -T, as SSH really runs
    admins: tuple  # accounts that can act as an administrator
    key_logins: frozenset  # admins whose key login, seen in SSH's log, would still work today
    logins: frozenset  # admins whose login of any kind, seen in SSH's log, would still work
    ports: tuple
    sources: tuple = ()  # (account, address) of each of those logins, for checking afterwards
    unreadable: str = ""  # why SSH's settings couldn't be read, if they couldn't


def sshd_settings(text: str) -> dict:
    """`sshd -T`: one setting a line, the first of each being the one in force. OpenSSH 10 writes
    the names as they're written in its settings, and older versions in lower case."""
    found: dict = {}
    for line in text.splitlines():
        key, _, value = line.strip().partition(" ")
        key = key.lower()
        if key and key not in found:
            found[key] = value.strip()
    return found


def sshd_lists(text: str) -> dict:
    """The settings `sshd -T` writes a line for each value of, such as AllowUsers."""
    found: dict = {}
    for line in text.splitlines():
        key, _, value = line.strip().partition(" ")
        key = key.lower()
        if key in ("allowusers", "denyusers", "allowgroups", "denygroups"):
            found.setdefault(key, []).extend(value.split())
    return found


def admin_accounts(group: str, passwd: str) -> tuple:
    """root, and each account in an administrators' group that can log in."""
    shells = {}
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) >= 7:
            shells[parts[0]] = parts[6]
    found = ["root"]
    for line in group.splitlines():
        parts = line.split(":")
        if len(parts) < 4 or parts[0] not in _ADMIN_GROUPS:
            continue
        for name in parts[3].split(","):
            name = name.strip()
            shell = shells.get(name)
            if shell is None or name in found:
                continue  # a member with no account here
            if shell.rsplit("/", 1)[-1] not in _NO_LOGIN:
                found.append(name)
    return tuple(found)


def accepted_logins(journal: str) -> dict:
    """Who sshd says logged in, how and from where, from `journalctl -o json`, as
    {account: {(method, address, fingerprint)}}, the fingerprint being that of the key, for a key
    login. Only what sshd's own processes wrote, as root, counts: anyone on the machine can write a
    line that looks like sshd's."""
    found: dict = {}
    for line in journal.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        if entry.get("_COMM") not in _SSHD_PROCESSES or entry.get("_UID") != "0":
            continue
        message = entry.get("MESSAGE")
        match = _ACCEPTED.match(message) if isinstance(message, str) else None
        if match:
            found.setdefault(match.group(2), set()).add(
                (match.group(1), match.group(3), match.group(4) or "")
            )
    return found


def key_files(settings: dict, name: str, home: str) -> list:
    """Where sshd looks for this account's keys."""
    files = []
    for pattern in settings.get("authorizedkeysfile", ".ssh/authorized_keys").split():
        if pattern.lower() == "none":
            continue
        path = pattern.replace("%%", "\0").replace("%h", home).replace("%u", name)
        path = path.replace("\0", "%")
        files.append(Path(path) if path.startswith("/") else Path(home) / path)
    return files


_MAX_KEY_FILE = 1024 * 1024


def _key_file_text(path: Path) -> str:
    """Read as root from a folder its account controls, so only a plain file, and only so much."""
    try:
        opened = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return ""
    try:
        if not stat.S_ISREG(os.fstat(opened).st_mode):
            return ""
        return os.read(opened, _MAX_KEY_FILE).decode("utf-8", errors="replace")
    except OSError:
        return ""
    finally:
        os.close(opened)


_KEY = re.compile(r"(?:^|\s)((?:ssh-|ecdsa-|sk-)\S+)\s+([A-Za-z0-9+/]+={0,2})(?:\s|$)")


def key_fingerprints(paths: list) -> set:
    """The SHA256 fingerprints, as sshd logs them, of the keys in these files that give a login:
    one held to a single command, as backup keys often are, doesn't, nor does a certificate
    authority's, whose logins carry another key's fingerprint."""
    found = set()
    for path in paths:
        for line in _key_file_text(path).splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            key = _KEY.search(line)
            if key is None:
                continue
            options = line[: key.start()].lower()
            if any(
                word in options for word in ("command=", "cert-authority", "expiry-time=", "from=")
            ):
                continue  # it may have expired, or not let in from where it logged in
            try:
                blob = base64.b64decode(key.group(2), validate=True)
            except ValueError:
                continue
            digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
            found.add(f"SHA256:{digest}")
    return found


def has_a_key(paths: list) -> bool:
    return bool(key_fingerprints(paths))


def _matches(pattern: str, name: str, groups: tuple, address: str, of_groups: bool) -> bool:
    """One AllowUsers-style pattern: NAME, or NAME@HOST where HOST may be an address or range."""
    if pattern.startswith("!"):
        return False
    who, at, host = pattern.rpartition("@")
    if not at:
        who, host = pattern, ""
    names = groups if of_groups else (name,)
    if not any(fnmatch.fnmatchcase(each, who) for each in names):
        return False
    if not host or of_groups:
        return True
    hits = []
    for entry in host.split(","):
        negated = entry.startswith("!")
        if _host_matches(entry.lstrip("!"), address):
            if negated:
                return False  # sshd: a negated match wins
            hits.append(entry)
    return bool(hits)


def _host_matches(host: str, address: str) -> bool:
    try:
        return ipaddress.ip_address(address) in ipaddress.ip_network(host, strict=False)
    except ValueError:
        return fnmatch.fnmatchcase(address, host)


def user_allowed(lists: dict, name: str, groups: tuple, address: str) -> bool:
    """sshd's own order: DenyUsers, AllowUsers, DenyGroups, then AllowGroups."""
    for key, allow, of_groups in (
        ("denyusers", False, False),
        ("allowusers", True, False),
        ("denygroups", False, True),
        ("allowgroups", True, True),
    ):
        patterns = lists.get(key)
        if not patterns:
            continue
        hit = any(_matches(each, name, groups, address, of_groups) for each in patterns)
        if hit != allow:
            return False
    return True


def login_still_works(
    settings: dict, lists: dict, name: str, groups: tuple, method: str, address: str, keyed: bool
) -> bool:
    """Whether SSH, as it's set today for this account from this address, would let this kind of
    login in again."""
    if not user_allowed(lists, name, groups, address):
        return False
    # A login held to one command, or shut in a folder, can't administer the machine.
    for setting in ("forcecommand", "chrootdirectory"):
        if settings.get(setting, "none").lower() not in ("none", ""):
            return False
    root = settings.get("permitrootlogin", "prohibit-password")
    if method == "publickey":
        if not keyed or settings.get("pubkeyauthentication", "yes") == "no":
            return False
        if name == "root" and root in ("no", "forced-commands-only"):
            return False
        return way_in(settings, {"publickey"})
    if name == "root" and root != "yes":
        return False
    if method == "password":
        if settings.get("passwordauthentication", "yes") == "no":
            return False
    elif settings.get("kbdinteractiveauthentication", "yes") == "no":
        return False
    return way_in(settings, {method.split("/")[0]} | ({"publickey"} if keyed else set()))


def way_in(settings: dict, methods: set) -> bool:
    """Whether AuthenticationMethods lets someone in with only these methods."""
    ways = settings.get("authenticationmethods", "any").split()
    if "any" in ways:
        return True
    for way in ways:
        steps = [step.split(":")[0] for step in way.split(",")]
        # A step twice, publickey,publickey say, wants two different keys, and one login shows one.
        if all(step in methods for step in steps) and len(steps) == len(set(steps)):
            return True
    return False


def keys_alone_suffice(settings: dict) -> bool:
    """Whether a key on its own logs in, once passwords are off: AuthenticationMethods can ask for
    a key and then a one-time code, which goes with keyboard-interactive."""
    return way_in(settings, {"publickey"})


_SUDO_ALL = re.compile(r"^\s*\((?:ALL|root)(?:\s*:\s*\S+)?\)\s*((?:[A-Z_]+:\s*)*)ALL\s*$")


def sudo_rule(listing: str) -> Optional[bool]:
    """From `sudo -l -U NAME`: None if it can't run everything as root, else whether that needs
    no password."""
    found = None
    for line in listing.splitlines():
        if "!" in line and line.lstrip().startswith("("):
            return None  # a rule taking commands away: what's left can't be told for sure
        match = _SUDO_ALL.match(line)
        if match:  # sudo goes by the last rule that matches
            tags = match.group(1)
            found = "NOPASSWD:" in tags and "PASSWD:" not in tags.replace("NOPASSWD:", "")
    return found


def account_expired(shadow: str, name: str, today: Optional[int] = None) -> bool:
    """Whether the account's expiry date (in days since 1970, from chage -E) has come."""
    day = int(time.time() // 86400) if today is None else today
    for line in shadow.splitlines():
        parts = line.split(":")
        if len(parts) > 7 and parts[0] == name and parts[7].strip().isdigit():
            return int(parts[7]) <= day
    return False


def usable_password(shadow: str, name: str) -> bool:
    for line in shadow.splitlines():
        parts = line.split(":")
        if len(parts) > 1 and parts[0] == name:
            return bool(parts[1]) and parts[1][0] not in "!*"
    return False


def _can_sudo(name: str, shadow: str) -> bool:
    """Whether this administrator could act as root once logged in. The person running this
    installer through sudo just has."""
    if name == "root" or name == os.environ.get("SUDO_USER"):
        return True
    sudo = shutil.which("sudo")
    if sudo is None:
        return False
    rule = sudo_rule(_run(sudo, "-n", "-l", "-U", name, check=False).stdout)
    return rule is True or (rule is False and usable_password(shadow, name))


def _groups_of(name: str) -> tuple:
    try:
        account = pwd.getpwnam(name)
        return tuple(grp.getgrgid(gid).gr_name for gid in os.getgrouplist(name, account.pw_gid))
    except (KeyError, OSError):
        return ()


def _sshd_for(sshd: str, name: str, address: str) -> str:
    """sshd's settings for a login by `name` from `address`, Match sections included."""
    spec = f"user={name},host={address},addr={address}"
    done = _run(sshd, "-T", "-C", spec, check=False)
    return done.stdout if done.returncode == 0 else ""


def _sshd_command() -> str:
    """sshd, able to show its settings: Ubuntu's starts SSH on demand, and until it has, the folder
    sshd insists on for itself isn't there."""
    with contextlib.suppress(OSError):
        Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
    return shutil.which("sshd") or "/usr/sbin/sshd"


def _shadow() -> str:
    try:
        return Path("/etc/shadow").read_text(encoding="utf-8")
    except OSError:
        return ""


def ssh_state(ss_output: str) -> SshState:
    ports = tuple(ssh_ports(ss_output, _ssh_listen()))
    sshd = _sshd_command()
    shown = _run(sshd, "-T", check=False) if Path(sshd).exists() else None
    if not (ports or ssh_active()) or shown is None:
        return SshState(False, {}, (), frozenset(), frozenset(), ports)
    if shown.returncode != 0:  # a Match on the local port, say, which sshd -T can't show
        why = plain_text(shown.stderr).strip() or "sshd -T failed"
        return SshState(True, {}, (), frozenset(), frozenset(), ports, (), why)
    settings = sshd_settings(shown.stdout)
    admins = admin_accounts(
        Path("/etc/group").read_text(encoding="utf-8"),
        Path("/etc/passwd").read_text(encoding="utf-8"),
    )
    shadow = _shadow()
    journal = _run(
        "journalctl",
        "-q",
        "--no-pager",
        "-o",
        "json",
        "--output-fields=MESSAGE,_COMM,_UID",
        *(f"_COMM={name}" for name in _SSHD_PROCESSES),
        check=False,
    ).stdout
    seen = accepted_logins(journal)
    keyed, logins, sources = set(), set(), []
    for name in admins:
        if name not in seen or account_expired(shadow, name) or not _can_sudo(name, shadow):
            continue
        try:
            home = pwd.getpwnam(name).pw_dir
        except KeyError:
            continue
        groups = _groups_of(name)
        for method, address, fingerprint in sorted(seen[name]):
            if method != "publickey" and not usable_password(shadow, name):
                continue  # the password that logged in has since been locked or removed
            text = _sshd_for(sshd, name, address)
            if not text:
                continue
            for_login = sshd_settings(text)
            # The very key that logged in has to be there still, where SSH looks for this login.
            keys = key_fingerprints(key_files(for_login, name, home))
            has_key = method == "publickey" and fingerprint in keys
            if login_still_works(
                for_login, sshd_lists(text), name, groups, method, address, has_key
            ):
                logins.add(name)
                sources.append((name, address))
                if method == "publickey" and keys_alone_suffice(for_login):
                    keyed.add(name)
    return SshState(
        True, settings, admins, frozenset(keyed), frozenset(logins), ports, tuple(sources)
    )


def passwords_on(settings: dict) -> bool:
    return (
        settings.get("passwordauthentication", "yes") != "no"
        or settings.get("kbdinteractiveauthentication", "yes") != "no"
    )


def passwords_problem(state: SshState) -> Optional[str]:
    """Why SSH passwords have to stay on, if they do."""
    if not state.key_logins:
        return (
            "no administrator account has a key login here that SSH would still let in, so turning"
            " passwords off could lock everyone out"
        )
    return None


def root_problem(state: SshState, passwords_off: bool) -> Optional[str]:
    """Why root login has to stay on, if it does."""
    others = (state.key_logins if passwords_off else state.logins) - {"root"}
    if not others:
        how = " with a key" if passwords_off else ""
        return (
            f"no other administrator account that can use sudo has logged in here{how}, so root"
            " may be the only way in"
        )
    return None


def blocking_kind(state: SshState, firewall: str) -> str:
    """What blocks repeated login failures here. "on": SSH's own blocking, on already. "ssh": SSH
    has it, turned off. Otherwise the firewall limits new connections: "ufw", or "nft" for a table
    of our own."""
    penalties = state.settings.get("persourcepenalties")
    if penalties is not None:
        return "ssh" if penalties == "no" else "on"
    return "ufw" if firewall == "ufw" else "nft"  # never ufw limit on someone else's ufw


def _yes(answer: Callable[[], str], prompt: str) -> bool:
    while True:
        typed = answer_with_prompt(answer, prompt).strip().lower()
        if typed in ("", "n", "no"):
            return False
        if typed in ("y", "yes"):
            return True
        say("Type yes or no.")


def choose_lockdown(
    state: SshState,
    firewall: str,
    answer: Optional[Callable[[], str]] = None,
    wanted: Optional[Choices] = None,
) -> Choices:
    """Each change, asked separately when there's someone to ask, or taken from `wanted` when not.
    A safety check that fails leaves that setting alone, and says why."""
    if not state.running:
        say(
            "\nSSH isn't running here, so its settings are left as they are. Turning it on isn't"
            " needed for this tool."
        )
        return Choices()
    if state.unreadable:
        say(
            f"\nSSH's settings couldn't be read ({state.unreadable}), so they're left as they are,"
            " and nothing about SSH is asked."
        )
        return Choices()
    say("\nThree changes to how people log in to this machine over SSH are up to you.")
    wanted = wanted or Choices()
    passwords_off = root_off = block = False
    if not passwords_on(state.settings):
        say("SSH already refuses passwords here.")
    else:
        problem = passwords_problem(state)
        if problem:
            say(f"SSH passwords stay on: {problem}. The web page reminds you while they're on.")
        elif answer is not None:
            names = ", ".join(sorted(state.key_logins))
            passwords_off = _yes(
                answer,
                "\nTurn off logging in to SSH with a password? Then only someone holding a key can"
                f" log in, and a key can't be guessed. A key login has worked here for: {names}."
                "\nType yes or no. Enter keeps passwords on.",
            )
        else:
            passwords_off = wanted.passwords_off
    if state.settings.get("permitrootlogin", "yes") == "no":
        say("SSH already refuses root logins here.")
    else:
        problem = root_problem(state, passwords_off)
        if problem:
            if answer is not None or wanted.root_off:
                say(f"Root login over SSH stays on: {problem}.")
        elif answer is not None:
            names = ", ".join(
                sorted((state.key_logins if passwords_off else state.logins) - {"root"})
            )
            root_off = _yes(
                answer,
                "\nTurn off logging in to SSH as root? Administrators then log in as themselves and"
                " use sudo, which leaves a record of who did what. Another administrator account"
                f" has logged in here: {names}.\nType yes or no. Enter keeps root login on.",
            )
        else:
            root_off = wanted.root_off
    kind = blocking_kind(state, firewall)
    if kind == "on":
        say("SSH already holds off an address that keeps failing to log in, for longer each time.")
    elif answer is not None:
        how = (
            "SSH then holds off an address that keeps failing to log in, for longer each time."
            if kind == "ssh"
            else "This system's SSH can't do that itself, so the firewall makes an address that"
            " opens SSH connections quickly, about 6 in 30 seconds, wait. That could slow a tool"
            " that logs in to this machine many times in a row."
        )
        block = _yes(
            answer,
            f"\nBlock addresses that keep trying to log in? {how}"
            "\nType yes or no. Enter leaves it off.",
        )
    else:
        block = wanted.block
    return Choices(passwords_off, root_off, block and kind != "on")


def wanted_ssh_settings(choices: Choices, kind: str) -> dict:
    """What `sshd -T` should say once SSH has taken the changes."""
    wanted = {}
    if choices.passwords_off:
        wanted["passwordauthentication"] = "no"
        wanted["kbdinteractiveauthentication"] = "no"
    if choices.root_off:
        wanted["permitrootlogin"] = "no"
    if choices.block and kind == "ssh":
        wanted["persourcepenalties"] = None  # anything but "no"
    return wanted


def sshd_drop_in(choices: Choices, kind: str, before: str = "") -> Optional[str]:
    """The file's text, keeping what an earlier run put there and these changes don't touch."""
    wanted = wanted_ssh_settings(choices, kind)
    if not wanted:
        return None
    names = {
        "passwordauthentication": "PasswordAuthentication no",
        "kbdinteractiveauthentication": "KbdInteractiveAuthentication no",
        "permitrootlogin": "PermitRootLogin no",
        "persourcepenalties": "PerSourcePenalties yes",
    }
    kept = [
        line.strip()
        for line in before.splitlines()
        if line.strip()
        and not line.lstrip().startswith("#")
        and line.split()[0].lower() in names
        and line.split()[0].lower() not in wanted
    ]
    lines = [
        "# Compromise Checker's installer, with the permission of the person installing it",
        "# (installation plan, I.4). SSH takes the first value it reads, so this file comes first.",
        *kept,
        *(names[key] for key in wanted),
    ]
    return "\n".join(lines) + "\n"


def ssh_settings_took(shown: dict, wanted: dict) -> list:
    """The settings SSH didn't take."""
    return [
        key
        for key, value in wanted.items()
        if (shown.get(key, "no") == "no" if value is None else shown.get(key) != value)
    ]


def still_with_passwords(sshd: str, sources: tuple) -> list:
    """The logins seen in SSH's log that would still be asked for a password, because a Match
    section in SSH's settings turns them back on for that account or address."""
    found = []
    for name, address in sources:
        text = _sshd_for(sshd, name, address)
        if text and passwords_on(sshd_settings(text)):
            found.append(f"{name} from {address}")
    return found


def still_allowing_root(sshd: str, sources: tuple) -> list:
    """The addresses root has logged in from that SSH would still let root in from, because a
    Match section in its settings says so."""
    found = []
    for name, address in sources:
        if name != "root":
            continue
        text = _sshd_for(sshd, "root", address)
        if text and sshd_settings(text).get("permitrootlogin", "no") != "no":
            found.append(address)
    return found


def _put_back(before: Optional[str]) -> None:
    if before is None:
        SSHD_DROP_IN.unlink(missing_ok=True)
    else:  # as an earlier run of this installer left it
        _write_file(SSHD_DROP_IN, before, 0o600)


def _reload_ssh() -> Optional[str]:
    """Each SSH service that's running takes the new settings, or why one didn't. One that isn't
    running, as Ubuntu's often isn't until someone connects, reads them when it starts."""
    for unit in ("ssh.service", "sshd.service"):  # Ubuntu's name, then Rocky's
        if _run("systemctl", "is-active", unit, check=False).stdout.strip() != "active":
            continue
        done = _run("systemctl", "reload", unit, check=False)
        if done.returncode != 0:
            return plain_text(done.stderr).strip() or f"{unit} didn't reload"
    return None


def _change_ssh(choices: Choices, kind: str, sources: tuple = ()) -> None:
    try:
        before: Optional[str] = SSHD_DROP_IN.read_text(encoding="utf-8")
    except FileNotFoundError:
        before = None
    text = sshd_drop_in(choices, kind, before or "")
    if text is None:
        return
    sshd = _sshd_command()
    SSHD_DROP_IN.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    _write_file(SSHD_DROP_IN, text, 0o600)
    if shutil.which("restorecon"):
        _run("restorecon", str(SSHD_DROP_IN), check=False)
    checked = _run(sshd, "-t", check=False)
    shown = sshd_settings(_run(sshd, "-T", check=False).stdout) if checked.returncode == 0 else {}
    missed = ssh_settings_took(shown, wanted_ssh_settings(choices, kind))
    why = None
    if checked.returncode != 0 or missed:
        why = plain_text(checked.stderr).strip() or f"SSH didn't take: {', '.join(missed)}"
    else:
        why = _reload_ssh()
        if why:
            _put_back(before)
            _reload_ssh()  # back to what it ran with, if it will
    if why:
        if checked.returncode != 0 or missed:
            _put_back(before)
        say(
            "SSH's settings were left as they were, because the change didn't work:"
            f" {why}. The rest of the install went ahead."
        )
        return
    if choices.passwords_off:
        left = still_with_passwords(sshd, sources)
        if left:
            say(
                "SSH no longer accepts passwords, except where a Match section in its settings"
                f" turns them back on: {', '.join(left)}. Logins already open stay open."
            )
        else:
            say("SSH no longer accepts passwords. Logins already open stay open.")
    if choices.root_off:
        left = still_allowing_root(sshd, sources)
        if left:
            say(
                "SSH no longer lets root log in, except where a Match section in its settings"
                f" still does: from {', '.join(left)}."
            )
        else:
            say("SSH no longer lets anyone log in as root.")
    if choices.block and kind == "ssh":
        say("SSH now holds off an address that keeps failing to log in.")


def ssh_limit_rules(ports: tuple) -> str:
    """About 6 new SSH connections from one address in 30 seconds, then one every 5 seconds: a
    burst of 6, refilled at 12 a minute, much as `ufw limit`. IPv6 is counted by /64, since one
    machine usually has a whole one. In a table of its own, before the firewall's own rules, so
    firewalld can't remove it and dropping here is final."""
    listed = ", ".join(ports)
    rule = "limit rate over 12/minute burst 6 packets"
    by64 = "ip6 saddr and ffff:ffff:ffff:ffff::"
    return f"""\
#!/usr/sbin/nft -f
# Compromise Checker's installer, with the permission of the person installing it (installation
# plan, I.4): this system's SSH can't hold off an address that keeps failing to log in by itself.
table inet {SSH_LIMIT_TABLE}
delete table inet {SSH_LIMIT_TABLE}
table inet {SSH_LIMIT_TABLE} {{
    set recent4 {{ type ipv4_addr; flags dynamic, timeout; timeout 1m; }}
    set recent6 {{ type ipv6_addr; flags dynamic, timeout; timeout 1m; }}
    chain input {{
        type filter hook input priority filter - 10; policy accept;
        iif "lo" accept
        tcp dport {{ {listed} }} ct state new update @recent4 {{ ip saddr {rule} }} drop
        tcp dport {{ {listed} }} ct state new update @recent6 {{ {by64} {rule} }} drop
    }}
}}
"""


def ssh_limit_unit(nft: str) -> str:
    """After nftables.service, whose own rules begin by clearing everything, and stopped, started
    and reloaded with it, so this comes back whatever it does."""
    return f"""\
[Unit]
Description=Compromise Checker: a limit on new SSH connections from each address
After=network-pre.target nftables.service firewalld.service
Before=network.target
PartOf=nftables.service
ReloadPropagatedFrom=nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={nft} -f {SSH_LIMIT_RULES}
ExecReload={nft} -f {SSH_LIMIT_RULES}
ExecStop=-{nft} delete table inet {SSH_LIMIT_TABLE}

[Install]
WantedBy=multi-user.target nftables.service
"""


def _limit_ssh_in_nftables(ports: tuple) -> None:
    nft = shutil.which("nft")
    if nft is None:
        say("Addresses aren't limited: this system has no nft command.")
        return
    SSH_LIMIT_RULES.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    _write_file(SSH_LIMIT_RULES, ssh_limit_rules(ports), 0o644)
    checked = _run(nft, "-c", "-f", str(SSH_LIMIT_RULES), check=False)
    if checked.returncode != 0:
        SSH_LIMIT_RULES.unlink()
        say(
            "Addresses aren't limited: the rules didn't pass nft's check:"
            f" {plain_text(checked.stderr)}"
        )
        return
    _write_file(SSH_LIMIT_UNIT, ssh_limit_unit(nft), 0o644)
    if shutil.which("restorecon"):
        _run("restorecon", str(SSH_LIMIT_RULES), str(SSH_LIMIT_UNIT), check=False)
    _run("systemctl", "daemon-reload")
    _run("systemctl", "enable", f"{SSH_LIMIT}.service")
    _run("systemctl", "restart", f"{SSH_LIMIT}.service")  # an earlier run's may hold other ports
    say(LIMITED)


def _remove_nftables_limit() -> None:
    """An earlier run's limit, when this run's answer is no."""
    if not SSH_LIMIT_UNIT.exists():
        return
    say("Taking away the limit on SSH connections an earlier run of this installer set up.")
    _run("systemctl", "disable", "--now", f"{SSH_LIMIT}.service", check=False)
    SSH_LIMIT_UNIT.unlink()
    SSH_LIMIT_RULES.unlink(missing_ok=True)
    _run("systemctl", "daemon-reload")


def apply_lockdown(
    choices: Choices,
    kind: str,
    sources: tuple = (),
    ufw_limited: bool = False,
    answered: bool = True,
) -> None:
    """At the end, once everything else has worked. ufw's limit is set with the firewall, and
    `ufw_limited` says whether it was. With nothing `answered`, an earlier run's limit stays."""
    _change_ssh(choices, kind, sources)
    if answered and not (choices.block and kind == "nft"):
        _remove_nftables_limit()
    if choices.block and kind == "nft":
        ports = tuple(ssh_ports(_run("ss", "-Hltnp", check=False).stdout, _ssh_listen()))
        if ports:
            _limit_ssh_in_nftables(ports)
        else:
            say("Addresses aren't limited: which port SSH listens on couldn't be found.")
    elif choices.block and kind == "ufw":
        say(LIMITED if ufw_limited else "Addresses aren't limited: the firewall wasn't turned on.")


# What the web page says about this machine: whether SSH takes passwords, and whether an update
# waits for a restart. SSH's settings are root's to read, so a small root service writes both down.
STATUS = "compromise-checker-status"
STATUS_FILE = Path("/var/lib") / STATUS / "machine.json"


STATUS_SCRIPT = PROGRAM / "machine_status.py"


def status_units(script: str = str(STATUS_SCRIPT)) -> dict:
    """`script` is root's copy of checker/machine_status.py from the installed release, which an
    update replaces in place. It's run as a file, without the release's other packages (-S), since
    it only needs the standard library and runs as root."""
    service = f"""[Unit]
Description=Compromise Checker: what the web page says about this machine's SSH and restarts
After=ssh.service sshd.service

[Service]
Type=oneshot
ExecStart={PROGRAM}/current/bin/python -I -S {script} {STATUS_FILE}
StateDirectory={STATUS}
StateDirectoryMode=0755
TimeoutStartSec=5min
UMask=0022
NoNewPrivileges=yes
ProtectSystem=full
ReadWritePaths=-/etc/issue
ProtectHome=yes
PrivateTmp=yes
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
LockPersonality=yes
RestrictRealtime=yes
"""
    timer = """[Unit]
Description=Compromise Checker: note this machine's SSH and restarts every hour

[Timer]
OnBootSec=2min
OnUnitActiveSec=1h

[Install]
WantedBy=timers.target
"""
    folder = Path("/etc/systemd/system")
    return {folder / f"{STATUS}.service": service, folder / f"{STATUS}.timer": timer}


def _status_script() -> str:
    """Root's own copy of the installed version's script, at a place that doesn't change."""
    found = _run(
        f"{PROGRAM}/current/bin/python",
        "-I",
        "-c",
        "import sysconfig; print(sysconfig.get_paths()['purelib'])",
    ).stdout.strip()
    script = Path(found) / "checker" / "machine_status.py"
    if not script.is_file():
        raise Stop(f"{script} isn't there after installing the tool. Run this installer again.")
    _write_file(STATUS_SCRIPT, script.read_text(encoding="utf-8"), 0o644)
    return str(STATUS_SCRIPT)


# --- Updates --------------------------------------------------------------------------------------
# A newer release is got ready by the tool's own account (checker/updates.py) and installed by this
# root service (checker/update_service.py), started by a path unit when a request file appears. The
# service reads nothing from the request: it checks the release again from scratch. It never
# contacts the network; the dependencies' wheels are fetched beforehand by the account. Its state
# folder is readable by all: the outcome it writes there is what the Updates page shows.
UPDATE = "compromise-checker-update"
UPDATES_FOLDER = DATA / "updates"


def update_units() -> dict:
    service = f"""[Unit]
Description=Compromise Checker: install a newer signed release that the tool's account got ready
After={UNIT}

[Service]
Type=oneshot
ExecStart={PROGRAM}/current/bin/python -I -P -m checker.update_service
Environment=HOME=/var/lib/{UPDATE}
Environment=PIP_NO_CACHE_DIR=1
Environment=PIP_DISABLE_PIP_VERSION_CHECK=1
StateDirectory={UPDATE}
StateDirectoryMode=0755
TimeoutStartSec=45min
UMask=0022
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
IPAddressDeny=any
IPAddressAllow=localhost
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native
CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_CHOWN
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
LockPersonality=yes
RestrictRealtime=yes
"""
    path = f"""[Unit]
Description=Compromise Checker: watch for a release got ready to install

[Path]
PathExists={UPDATES_FOLDER}/request
Unit={UPDATE}.service

[Install]
WantedBy=multi-user.target
"""
    folder = Path("/etc/systemd/system")
    return {folder / f"{UPDATE}.service": service, folder / f"{UPDATE}.path": path}


def _watch_for_updates() -> None:
    units = update_units()
    for path, text in units.items():
        _write_file(path, text, 0o644)
    if shutil.which("restorecon"):
        _run("restorecon", *(str(path) for path in units), check=False)
    _run("systemctl", "daemon-reload")
    _run("systemctl", "enable", "--now", f"{UPDATE}.path")


def _note_the_machine() -> None:
    units = status_units(_status_script())
    for path, text in units.items():
        _write_file(path, text, 0o644)
    if shutil.which("restorecon"):
        _run("restorecon", *(str(path) for path in units), check=False)
    _run("systemctl", "daemon-reload")
    _run("systemctl", "enable", f"{STATUS}.timer")
    _run("systemctl", "start", f"{STATUS}.service")  # now, so the page is right from the start
    _run("systemctl", "start", f"{STATUS}.timer")


def _set_up_apache(web: Web, apache: Apache, secret: str) -> None:
    say(f"Setting up Apache to give {web.name} a certificate and pass requests to the tool.")
    _allow_proxy_under_selinux()
    if apache is APACHE_APT:
        _run("a2enmod", "-q", "md", "ssl", "proxy", "proxy_http", "headers")
        _run("a2dismod", "-q", "-f", "http2", check=False)
        _run("a2dissite", "-q", "000-default", check=False)
    if apache.store is not None:
        apache.store.mkdir(mode=0o755, parents=True, exist_ok=True)
    _write_file(apache.config, apache_config(web, secret, apache.store), 0o600)
    if apache is APACHE_APT:
        _run("a2ensite", "-q", "compromise-checker")
    if shutil.which("restorecon"):
        _run("restorecon", str(apache.config), check=False)
    if apache is APACHE_DNF:  # makes the certificate Rocky's own default settings point to
        _run("systemctl", "start", "httpd-init.service", check=False)
    checked = _run(*apache.check, check=False)
    if checked.returncode != 0:
        raise Stop(
            f"Apache's settings didn't pass its own check:\n{plain_text(checked.stderr)}\n"
            "Run this installer again once that's dealt with."
        )
    for path, text in reload_units(apache, web).items():
        _write_file(path, text, 0o644)
    _run("systemctl", "daemon-reload")
    _run("systemctl", "enable", "--now", f"{RELOAD}.timer")
    _open_firewall()  # first, so Let's Encrypt's check can get in as soon as Apache asks
    _run("systemctl", "enable", apache.service)
    _run("systemctl", "restart", apache.service)


def _undo_web_address(apache: Apache) -> None:
    """An earlier run that didn't finish may have set up a web address. Without one, the tool trusts
    whatever reaches it, so nothing may still be passing it requests from outside."""
    marker = read_marker()
    if not (WEB_MARKER.exists() or apache.config.exists()):
        return
    say("Taking down the web address an earlier run of this installer began to set up.")
    if apache.config.exists():
        if apache is APACHE_APT:
            _run("a2dissite", "-q", "compromise-checker", check=False)
        apache.config.unlink()
    _run("systemctl", "disable", "--now", f"{RELOAD}.timer", check=False)
    # Apache must really stop passing requests on before this goes on: the tool is about to start
    # trusting whatever reaches it. If it can't, the marker stays, so a later run tries again.
    exists = _run("systemctl", "cat", apache.service, check=False).returncode == 0
    if not exists:
        pass  # an earlier run stopped before Apache was installed
    elif not marker.get("apache_before"):  # Apache came with this installer, and goes with it
        _run("systemctl", "disable", "--now", apache.service)
    elif _service_running(apache.service):
        _run("systemctl", "reload", apache.service)
    left = _undo_openings(marker)
    if left:
        write_marker(left)
        say(
            "These couldn't be undone, and are noted so a later run of this installer tries again:"
            f" {', '.join(sorted(left))}."
        )
    else:
        WEB_MARKER.unlink(missing_ok=True)


def _undo_openings(marker: dict) -> dict:
    """The firewall openings and SELinux changes this installer made, each undone. What couldn't
    be is returned, to stay on record."""
    left: dict = {}

    def keep(key: str, value) -> None:
        if isinstance(value, str) and key not in ("port_label",):
            left[key] = sorted(set(left.get(key, [])) | {value})
        else:
            left[key] = value

    running = (
        shutil.which("firewall-cmd") is not None
        and _run("firewall-cmd", "--state", check=False).returncode == 0
    )
    for noted in marker.get("firewalld_runtime", []):
        zone, _, service = noted.rpartition(":")  # "zone:service", or an older run's "service"
        where = (f"--zone={zone}",) if zone else ()
        command = ("firewall-cmd", *where, f"--remove-service={service}")
        if running and _run(*command, check=False).returncode:
            keep("firewalld_runtime", noted)
    for noted in marker.get("firewalld_permanent", []):
        zone, _, service = noted.rpartition(":")
        # With firewalld stopped, its permanent rules can still be changed, offline.
        if running:
            command = ("firewall-cmd", "--permanent", *((f"--zone={zone}",) if zone else ()))
            command += (f"--remove-service={service}",)
        elif zone:
            command = (
                "firewall-offline-cmd",
                f"--zone={zone}",
                f"--remove-service-from-zone={service}",
            )
        else:
            command = ("firewall-offline-cmd", f"--remove-service={service}")
        if not shutil.which(command[0]) or _run(*command, check=False).returncode:
            keep("firewalld_permanent", noted)
    for port in marker.get("ufw", []):
        if not shutil.which("ufw") or _run("ufw", "delete", "allow", port, check=False).returncode:
            keep("ufw", port)
    if marker.get("selinux_switch"):
        if (
            not shutil.which("setsebool")
            or _run("setsebool", "-P", SELINUX_SWITCH, "0", check=False).returncode
        ):
            keep("selinux_switch", True)
    label = marker.get("port_label")
    if label:
        command = (
            ("semanage", "port", "-d", "-p", "tcp", str(PORT))
            if label == "added"
            else ("semanage", "port", "-m", "-t", label, "-p", "tcp", str(PORT))
        )
        if not shutil.which("semanage") or _run(*command, check=False).returncode:
            keep("port_label", label)
    return left


def stored_certificate(web: Web, apache: Apache, where: str = "domains") -> Optional[Path]:
    """mod_md keeps a new certificate in "staging" until Apache reloads, then in "domains"."""
    for store in apache.stores:
        path = store / where / web.name / "pubcert.pem"
        if path.is_file():
            return path
    return None


def served_certificate(name: str) -> Optional[bytes]:
    """What Apache hands someone asking for `name`, read without judging it: a test certificate
    isn't trusted, and the comparison with what mod_md stored is what counts here."""
    try:
        context = tls_client(verify=False)
        with socket.create_connection(("127.0.0.1", 443), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname=name) as tls:
                return tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError):
        return None


def first_certificate(pem: str) -> Optional[bytes]:
    match = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.DOTALL)
    return ssl.PEM_cert_to_DER_cert(match.group(0)) if match else None


def wait_for_certificate(web: Web, apache: Apache, seconds: float = CERTIFICATE_SECONDS) -> bool:
    say("Getting a certificate from Let's Encrypt. This usually takes under a minute.")
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        stored = stored_certificate(web, apache)
        if stored is not None:
            wanted = first_certificate(stored.read_text(encoding="utf-8", errors="replace"))
            if wanted is not None and served_certificate(web.name) == wanted:
                return True
        if stored_certificate(web, apache, "staging") is not None:
            _run("systemctl", "reload", apache.service)  # takes it from staging into use
            time.sleep(3)
            continue
        time.sleep(5)
    return False


def _proxy_secret(seconds: float = PAGE_SECONDS) -> str:
    """The tool makes it when it first starts with a public address."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if PROXY_SECRET.is_file() and not PROXY_SECRET.is_symlink():
            text = PROXY_SECRET.read_text(encoding="utf-8", errors="replace").strip()
            if _SECRET.fullmatch(text):
                return text
        time.sleep(2)
    raise Stop("The web interface didn't make its proxy secret. Run this installer again.")


def install(
    version: str,
    source: Optional[Path],
    new_machine: bool,
    web: Optional[Web] = None,
    ask: bool = False,
    dns_minutes: float = DNS_WAIT_MINUTES,
    lockdown: Optional[Choices] = None,
    console_notice: bool = False,
    repairing: bool = False,
) -> int:
    """`lockdown` holds the answers to the three questions about SSH, when they aren't to be asked.
    With neither those nor a terminal, nothing about SSH is changed. `console_notice` puts the
    first-setup link above the console's login prompt as well, for a machine nobody has a terminal
    on, such as one set up from Linode's form."""
    os.umask(0o022)  # what's installed has to be readable by the tool's account, and no more
    if os.geteuid() != 0:
        raise Stop("This has to be run as an administrator: sudo python3 -I install.py")
    if os.uname().machine != "x86_64":
        raise Stop(f"Only x86 machines are supported so far, and this is {os.uname().machine}.")
    if not Path("/run/systemd/system").is_dir():
        raise Stop("This needs a machine running systemd. This run changed nothing.")
    system = which_system(Path("/etc/os-release").read_text(encoding="utf-8"))
    if system.personal:
        refused = personal_refusals(new_machine, web, lockdown, console_notice)
        if refused:
            raise Stop(
                f"On {system.name}, someone's own computer, the tool only answers on the computer"
                f" itself and leaves SSH as it is, so these don't apply: {', '.join(refused)}."
                " This run changed nothing."
            )
    there = installed()
    step = repair_step(
        there, tool_works() if there else True, repairing, running_version(), version
    )
    if step == "repair":
        return repair(system, version, source)
    if step == "other version":
        raise Stop(
            f"Compromise Checker {running_version()} is installed here and no longer starts with"
            f" this machine's Python. This installer is for {version}, an older version, which"
            f" can't take its place. {kept_installer_command()} This run changed nothing."
        )
    if step == "works":
        say("Compromise Checker still starts with this machine's Python: nothing to repair.")
        return 0
    if step == "absent":
        # pacman's hook, left by an install that didn't finish or one taken away: nothing to do.
        say("Compromise Checker isn't installed here, so there's nothing to repair.")
        return 0
    if there:
        say(f"Compromise Checker is already installed here. For a setup link: sudo {LINK_COMMAND}")
        if web is not None:
            say(
                "The web address wasn't applied: an installed machine can't be switched yet. To use"
                " one, install on a new machine."
            )
        return 0
    say(f"Installing Compromise Checker {version} on {system.name}.")
    with tempfile.TemporaryDirectory(prefix="compromise-checker-") as work:
        staged = Path(work)
        say("Checking the release's signature.")
        get_release(fetcher(source, version), version, RELEASE_KEY, staged)
        say("The signature is good.")
        can_look = shutil.which("ss") is not None
        ss_output = _run("ss", "-Hltnp", check=False).stdout if can_look else ""
        if not port_free(PORT) and not _service_running():
            holder = port_in_use(ss_output, PORT) or "Something else"
            raise Stop(
                f"{holder} is using port {PORT}, which this tool needs. This run changed nothing."
            )
        if system.personal:
            confirm_personal(input if sys.stdin.isatty() else None)
        elif not new_machine:
            passwd = Path("/etc/passwd").read_text(encoding="utf-8")
            mine = apache_for(system)
            ours = WEB_MARKER.exists() and not read_marker().get("apache_before")
            left = frozenset(
                (program, port)
                for program in (mine.service, "httpd")
                for port in ("80", "443")
                if ours
            )
            signs = signs_of_use(ss_output, passwd, os.environ.get("SUDO_USER"), left)
            if can_look:
                signs += udp_signs(_run("ss", "-Hlunp", check=False).stdout)
            if not can_look:
                signs.append(
                    Sign(
                        "the programs accepting connections couldn't be listed",
                        "The ss command isn't here, so something else could be running unseen.",
                    )
                )
            if signs:
                if not sys.stdin.isatty():
                    listed = "".join(f"\n  - {sign.what}" for sign in signs)
                    raise Stop(
                        "This machine looks like it's being used for something else, and there's"
                        f" nobody here to ask:{listed}\nRun this in a terminal. This run"
                        " changed nothing."
                    )
                ask_about_use(signs, input)
        if ask and web is None and not system.personal:
            web = ask_route(input)
        apache = apache_for(system) if web else None
        if not system.personal:
            found = running_firewall()
            mine = "ufw" if system.install is _APT else "firewalld"
            # ufw's limit only goes on a ufw this installer sets up: on someone else's it could open
            # SSH wider than their own rule does, or sit behind it and do nothing.
            firewall = (found or mine) if firewall_is_ours(found) else "someone else's"
            state = ssh_state(ss_output)
            kind = blocking_kind(state, firewall)
            asking = lockdown is None and sys.stdin.isatty()
            choices = choose_lockdown(state, firewall, input if asking else None, lockdown)
        if web is not None and apache is not None:
            problem = _web_ports_problem(apache)
            if problem:
                raise Stop(f"{problem} This run changed nothing.")
            stopped = False
            if WEB_MARKER.exists() and _service_running(apache.service):
                _run(
                    "systemctl", "stop", apache.service
                )  # an earlier run's, so the check can listen
                stopped = True
            try:
                _reachable(web, dns_minutes)
            except Stop:
                if stopped:
                    _run("systemctl", "start", apache.service, check=False)
                raise
            if not WEB_MARKER.exists():
                before = any(shutil.which(command) for command in ("apache2", "httpd"))
                write_marker({"name": web.name, "apache_before": bool(before)})
        if system.personal:
            _install_pacman(system, input)
        else:
            _install_packages(system, apache.packages if apache else ())
            if apache is APACHE_APT and not read_marker().get("apache_before"):
                # Ubuntu starts Apache, with its welcome page, as soon as it's installed.
                _run("a2dissite", "-q", "000-default", check=False)
                _run("systemctl", "stop", apache.service, check=False)
            if web is None:
                _undo_web_address(apache_for(system))
            # Answers only count when the questions could be asked: not with SSH off or unreadable.
            answered = (asking or lockdown is not None) and state.running and not state.unreadable
            # Not asked: an earlier run's limit, if there is one, stays as it was.
            limit = (choices.block and kind == "ufw") if answered else None
            ufw_limited = set_up_firewall(system, limit=limit)
            turn_updates_on(system)
        _run("systemctl", "stop", UNIT, check=False)  # one left by an install that didn't finish
        if not port_free(PORT):  # with that stopped, whatever's left isn't this tool
            raise Stop(f"Something else is using port {PORT}, which this tool needs.")
        uid = _make_account()
        _make_folders()
        _install_program(system, version, staged)
    address = web.address if web else ADDRESS
    _write_file(LINK_COMMAND, link_command(address), 0o755)
    _start_user_manager(uid)
    _write_file(UNIT_FILE, web_unit(uid, web.address if web else None), 0o644)
    _set_labels()
    _run("systemctl", "daemon-reload")
    if not system.personal:
        _turn_sleep_off()
    _run("systemctl", "enable", "--now", UNIT)
    headers = None
    certified = True
    if web is not None and apache is not None:
        secret = _proxy_secret()
        headers = {"Host": web.name, PROXY_HEADER: secret, "X-Forwarded-For": "127.0.0.1"}
        _wait_for_page(ADDRESS, headers)
        _set_up_apache(web, apache, secret)
        certified = wait_for_certificate(web, apache)
    else:
        _wait_for_page(ADDRESS)
    link = new_link(address)
    if not system.personal:
        apply_lockdown(choices, kind, state.sources, ufw_limited, answered)
    _note_the_machine()
    _watch_for_updates()
    if system.personal:
        write_menu_entry()  # before the install counts as finished, so a failure here shows
    _write_file(FINISHED, f"{version}\n", 0o644)
    if system.personal:
        write_python_hook()  # once installed: before, it would only report that nothing is
    if system.personal:
        say(
            f"\nCompromise Checker is installed. It answers only on this computer, at {ADDRESS},"
            " and it's in the menu as Compromise Checker."
        )
        where = "in a browser on this computer"
    elif web is None:
        say("\nCompromise Checker is installed, and it only answers on this machine for now.")
        where = "in a browser on this machine"
    else:
        say(f"\nCompromise Checker is installed at {web.address}")
        where = "in a browser"
        if web.allowed:
            say(f"Only these addresses can reach it: {', '.join(web.allowed)}")
        if not certified:
            say(
                "\nLet's Encrypt hasn't given it a certificate yet, so the page won't work until it"
                " does. Apache keeps trying by itself, and starts using the certificate within the"
                " hour after it arrives. The usual cause is a firewall at the hosting provider that"
                " blocks port 80 or 443: let both in."
            )
    if console_notice and link is not None:
        try:
            write_console_notice(link)
        except OSError as exc:  # installed all the same: the link is in the output and the log
            say(f"\nThe link couldn't be put on the console ({exc}); it's below.")
    if link is None:
        say(f"\nThere's already an account, so sign in at {address}/login")
    else:
        say(
            f"\nOpen this link {where} to create the first account. It works once, within an"
            f" hour:\n\n{link}\n"
            f"\nIf you lose it, or it runs out, this makes a new one: sudo {LINK_COMMAND}"
            "\n\nOnce you're signed in, First setup shows how to back up the evidence key. Without"
            " it, nothing stored can be read, and the tool doesn't back up the evidence itself:"
            " if this machine is lost, so is each server's history."
        )
    if not system.personal:
        say("\nThe machine is meant to stay on and be used only for this.")
    return 0


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description="Install Compromise Checker on this machine.")
    parser.add_argument(
        "--from",
        dest="source",
        type=Path,
        help="a folder holding the release, instead of downloading it; its files are checked just"
        " the same",
    )
    parser.add_argument(
        "--new-machine",
        action="store_true",
        help="skip the check for other use, on a machine just created for this",
    )
    parser.add_argument(
        "--web-address",
        metavar="NAME",
        help="the web address people will use, such as checker.example.org, instead of asking",
    )
    parser.add_argument(
        "--allow",
        metavar="ADDRESSES",
        default="",
        help="only these addresses or ranges can reach the page, apart by spaces",
    )
    parser.add_argument(
        "--ssh-passwords-off",
        action="store_true",
        help="turn off SSH logins with a password, instead of asking; only done if a key login has"
        " worked for an administrator account",
    )
    parser.add_argument(
        "--root-login-off",
        action="store_true",
        help="turn off SSH logins as root, instead of asking; only done if another administrator"
        " account has logged in",
    )
    parser.add_argument(
        "--block-login-failures",
        action="store_true",
        help="hold off addresses that keep trying to log in over SSH, instead of asking",
    )
    parser.add_argument(
        "--console-notice",
        action="store_true",
        help="show the first-setup link above the console's login prompt too, for a machine set up"
        " with no terminal, such as from Linode's form",
    )
    parser.add_argument(
        "--repair",
        action="store_true",
        help="build the installed version again if it no longer starts with this machine's Python"
        " (pacman runs this on Omarchy after a Python update)",
    )
    parser.add_argument("--test-certificates", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--dns-wait-minutes", type=float, default=DNS_WAIT_MINUTES, help=argparse.SUPPRESS
    )
    arguments = parser.parse_args(argv)
    if "@" in VERSION:
        print("This is the installer's source. Use the one from a release.", file=sys.stderr)
        return 2
    try:
        web = None
        if arguments.web_address:
            web = Web(
                web_name(arguments.web_address),
                allowed_ranges(arguments.allow),
                arguments.test_certificates,
            )
        elif arguments.allow:
            raise Stop("--allow only means something with --web-address.")
        ask = web is None and sys.stdin.isatty()
        wanted = Choices(
            arguments.ssh_passwords_off, arguments.root_login_off, arguments.block_login_failures
        )
        return install(
            VERSION,
            arguments.source,
            arguments.new_machine,
            web,
            ask,
            arguments.dns_wait_minutes,
            wanted if any(wanted) else None,
            arguments.console_notice,
            arguments.repair,
        )
    except Stop as exc:
        print(f"\n{exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopped. Run this installer again to continue.", file=sys.stderr)
        return 1
    except OSError as exc:  # a full disk, or a command that isn't here
        print(f"\nThis couldn't go on: {exc}\nRun this installer again.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
