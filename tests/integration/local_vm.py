"""Throwaway servers as virtual machines on this computer: the distributions' own cloud images, for
proofs that cost nothing. It needs Docker, /dev/kvm and the internet.

QEMU runs inside a container, so nothing is installed here and removing the container removes the
machine. Each image is fetched once, checked against the maker's own list of hashes, and kept in
~/.cache/compromise-checker-vms: delete one there to have a newer one fetched. The Docker image QEMU
is in (1.2 GB) and an empty Docker network stay for the next run too, both named
compromise-checker-vm. `docker ps -a --filter label=compromise-checker-vm` finds a machine that a
killed run left behind."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import threading
import urllib.request
from dataclasses import dataclass
from pathlib import Path

NAME = "compromise-checker-vm"  # of the Docker image, the network and the label
KEPT = Path.home() / ".cache" / "compromise-checker-vms"
RUNNER = """FROM archlinux:latest
RUN pacman -Syu --noconfirm --needed qemu-base libisoburn >/dev/null \\
 && rm -rf /var/cache/pacman/pkg/*
"""
_UBUNTU = "https://cloud-images.ubuntu.com/releases/{0}/release/"
_ROCKY = "https://dl.rockylinux.org/pub/rocky/{0}/images/x86_64/"
_ALMA = "https://repo.almalinux.org/almalinux/{0}/cloud/x86_64/images/"
_ARCH = "https://geo.mirror.pkgbuild.com/images/latest/"
_ARCH_IMAGE = "Arch-Linux-x86_64-cloudimg.qcow2"
_ROCKY_IMAGE = "Rocky-{0}-GenericCloud-Base.latest.x86_64.qcow2"
# Where each is, its name there, and the list of hashes beside it.
IMAGES = {
    **{
        f"ubuntu{n}": (
            _UBUNTU.format(n),
            f"ubuntu-{n}-server-cloudimg-amd64.img",
            "SHA256SUMS",
        )
        for n in ("22.04", "24.04", "26.04")
    },
    **{
        f"rocky{n}": (
            _ROCKY.format(n),
            _ROCKY_IMAGE.format(n),
            _ROCKY_IMAGE.format(n) + ".CHECKSUM",
        )
        for n in ("9", "10")
    },
    **{
        f"alma{n}": (
            _ALMA.format(n),
            f"AlmaLinux-{n}-GenericCloud-latest.x86_64.qcow2",
            "CHECKSUM",
        )
        for n in ("9", "10")
    },
    "arch": (_ARCH, _ARCH_IMAGE, _ARCH_IMAGE + ".SHA256"),
    # Omarchy has no cloud image: readonly_proof's setup makes an Arch server Omarchy.
    "omarchy": (_ARCH, _ARCH_IMAGE, _ARCH_IMAGE + ".SHA256"),
}
# What Linode's images have and the makers' own cloud images don't, so that the servers here are
# like those the other proofs run on.
MORE = {
    "rocky9": "firewalld audit",
    "rocky10": "firewalld audit audit-rules",
    "alma9": "firewalld audit",
    "alma10": "firewalld audit audit-rules fwupd",
}
START = """set -e; cd /var/tmp
echo "nameserver $DNS" > /etc/resolv.conf
qemu-img create -q -f qcow2 -b /image.qcow2 -F qcow2 disk.qcow2 40G
printf '%s' "$USER_DATA" > user-data; printf '%s' "$META_DATA" > meta-data
xorriso -as mkisofs -quiet -V cidata -J -r -o seed.iso user-data meta-data 2>/dev/null
exec qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m "$MEM" -display none -monitor none \
    -serial stdio -drive file=disk.qcow2,if=virtio -drive file=seed.iso,if=virtio,format=raw \
    -nic user,model=virtio-net-pci,hostfwd=tcp:0.0.0.0:22-:22
"""


_stopping = threading.Event()
_starting = threading.Lock()  # held while a server is made, so stopping can wait for it
DISK = 12  # GB one may come to use: Omarchy's packages are the most


def docker(*words: str, text: str = "") -> str:
    done = subprocess.run(  # noqa: S603
        ["docker", *words],  # noqa: S607
        input=text,
        capture_output=True,
        text=True,
        timeout=900,
    )
    if done.returncode:
        raise RuntimeError(f"docker {words[0]}: {done.stderr.strip()[-800:]}")
    return done.stdout.strip()


def memory(distro: str) -> int:
    """In MB. Omarchy's packages at once are more than 2 GB holds."""
    return 3072 if distro == "omarchy" else 2048


def at_once(distros: list[str], asked: int | None = None) -> int:
    """How many of these fit in the memory that's free now, with 2 GB left over, or as many as
    asked for; and in the free disk space where Docker keeps things, with 10 GB left over."""
    lines = Path("/proc/meminfo").read_text().splitlines()
    free = int(next(x for x in lines if x.startswith("MemAvailable")).split()[1]) // 1024
    fit = max(1, (free - 2048) // (max(map(memory, distros)) + 300))
    where = Path(docker("info", "-f", "{{.DockerRootDir}}"))
    space = shutil.disk_usage(where if where.exists() else "/").free // 10**9 - 10
    if space < DISK:
        raise RuntimeError(f"a server needs {DISK} GB of disk free under {where}, and 10 to spare")
    return min(asked or fit, space // DISK, len(distros))


def listed_hash(listed: str, name: str) -> str | None:
    """A file's SHA-256 in a list of them: `HASH  NAME`, `HASH *NAME` or `SHA256 (NAME) = HASH`."""
    for line in listed.splitlines():
        words = re.split(r"[\s()*=]+", line.strip())
        found = [w for w in words if re.fullmatch(r"[0-9a-f]{64}", w)]
        if name in words and found:
            return found[0]
    return None


def image(distro: str) -> Path:
    """The distribution's image, fetched and checked if it isn't here yet."""
    where, name, hashes = IMAGES[distro]
    target = KEPT / name
    if target.exists():
        return target
    KEPT.mkdir(parents=True, exist_ok=True)
    print(f"{distro}: fetching {name}", flush=True)
    with urllib.request.urlopen(where + hashes, timeout=60) as answer:  # noqa: S310 - https above
        wanted = listed_hash(answer.read().decode(), name)
    if wanted is None:
        raise RuntimeError(f"{where}{hashes} doesn't name {name}")
    part = target.with_name(f"{name}.{os.getpid()}.part")
    digest = hashlib.sha256()
    try:
        with (
            urllib.request.urlopen(where + name, timeout=60) as answer,  # noqa: S310
            part.open("wb") as out,
        ):
            while piece := answer.read(1 << 20):
                digest.update(piece)
                out.write(piece)
        if digest.hexdigest() != wanted:
            raise RuntimeError(f"{name} isn't what {hashes} says")
        part.rename(target)
    finally:
        part.unlink(missing_ok=True)
    return target


def _name_server() -> str:
    """This computer's own: Docker's answer on an address a machine in the container can't reach."""
    for path in ("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"):
        try:
            lines = Path(path).read_text().splitlines()
        except OSError:
            continue
        for words in map(str.split, lines):
            if words[:1] == ["nameserver"] and re.fullmatch(r"(?!127\.)[0-9.]+", words[1]):
                return words[1]
    raise RuntimeError("no name server that a virtual machine could use")


def get_ready(distros: list[str]) -> str:
    """The images, the program that runs them and their network. Returns the address this computer
    has there, which is where the servers see its connections come from."""
    if not os.access("/dev/kvm", os.W_OK):
        raise RuntimeError("/dev/kvm can't be used here, and without it a server takes too long")
    for distro in {IMAGES[d][1]: d for d in distros}.values():  # Arch's is Omarchy's too
        image(distro)
    docker("build", "-q", "-t", NAME, "-", text=RUNNER)
    if NAME not in docker("network", "ls", "--format", "{{.Name}}").split():
        docker("network", "create", NAME)
    return docker("network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", NAME)


@dataclass
class Machine:
    label: str
    address: str

    def last_words(self) -> str:
        """The end of what it wrote on its console."""
        done = subprocess.run(  # noqa: S603
            ["docker", "logs", "--tail", "15", self.label],  # noqa: S607
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,  # QEMU's own complaints
            text=True,
            errors="replace",
            timeout=60,
        )
        return done.stdout.strip()

    def remove(self) -> None:
        docker("rm", "-f", self.label)


def start(distro: str, label: str, key: str) -> Machine:
    """A new server, still starting, that lets root in with this public key."""
    # At the first start only: again at the next, dnf could bring newer packages in mid-proof.
    once = ["rm -rf /var/lib/pacman/sync"]  # of the image's day: a package named there may be gone
    if packages := MORE.get(distro):
        once += [f"dnf -y -q install {packages}", "systemctl enable --now firewalld auditd"]
    if distro == "alma10":
        once += ["systemctl start fwupd"]
    user_data = (
        "#cloud-config\ndisable_root: false\nssh_pwauth: false\nusers:\n  - name: root\n"
        f"    ssh_authorized_keys: ['{key}']\nbootcmd:\n"
        + "".join(f"  - cloud-init-per once proof-{n} {c}\n" for n, c in enumerate(once))
    )
    settings = {
        "DNS": _name_server(),
        "MEM": str(memory(distro)),
        "USER_DATA": user_data,
        "META_DATA": f"instance-id: {label}\nlocal-hostname: proof\n",
    }
    machine = Machine(label, "")
    kept = image(distro)
    with _starting:
        if _stopping.is_set():
            raise RuntimeError("stopped")
        try:
            docker(
                *("run", "-d", "--name", label, "--label", f"{NAME}={os.getpid()}"),
                *("--network", NAME, "--memory", f"{memory(distro) + 1024}m"),
                *("--device", "/dev/kvm", "-v", f"{kept}:/image.qcow2:ro"),
                *(word for name, value in settings.items() for word in ("-e", f"{name}={value}")),
                *(NAME, "bash", "-c", START),
            )
            machine.address = docker(
                "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", label
            )
        except Exception:
            machine.remove()  # Docker can fail after making the container
            raise
    return machine


def remove_started() -> None:
    """Every server this process started that's still there, and no new one from now on."""
    _stopping.set()
    with _starting:  # one on its way is there now
        left = docker("ps", "-aq", "--filter", f"label={NAME}={os.getpid()}").split()
        if left:
            docker("rm", "-f", *left)
