"""Proof that an update reports nothing for nothing: a server checked by this code, against a
baseline an older release made, gives the findings the older release gives.

0.3.12 failed this. It read more of a server than the releases before it, took some of that for
new SSH settings, and a server that read 7% read 37% after the update (2026-12-30).

For each system it starts a server of that kind on this computer (local_vm.py) and sets it up as
readonly_proof.py does. Each older release, as published, checks it and accepts a baseline. Then
the server restarts and the older release checks it again. This checkout takes over a copy of the
stored files, as an update does, and gives its report twice: of that stored check, which is what
people see first, and of a new check of its own. Each is compared with the older release's report.
It fails if this checkout
- reports a finding the older release doesn't, or gives one more weight or a higher band,
- comes to a higher estimate or finds a chain of events the older release doesn't,
- has a note, or on the fleet page a doubt or another line of its state, that's new, or
- couldn't run a check, finish the collection or use the older release's baseline.
What this checkout no longer reports is listed, and doesn't fail: read that too. It installs no
threat packs, and doesn't compare the words of a finding that stayed the same otherwise.

A release can mean to report more, a new check say. The proof can't tell, so it lists what's new
and fails: read each one, and if an update should tell people that, add it to MEANT with the reason.

Run by hand before a release, not in CI. It needs Docker, /dev/kvm, uv and the internet, and costs
nothing. A system takes 5 to 20 minutes, and as many run at once as there's memory for: all nine
took 34 minutes on a laptop with 24 GB.

    python tests/integration/old_baseline_proof.py                    # every system
    python tests/integration/old_baseline_proof.py rocky10 arch       # or only these
    python tests/integration/old_baseline_proof.py --from 0.3.11      # another older release"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]
import local_vm  # noqa: E402
from install_proof import Node  # noqa: E402
from readonly_proof import run_label, setup_notes, setup_script, setup_timeout  # noqa: E402
from update_proof import LATEST, fetched, installed  # noqa: E402

from checker.checks import BANDS  # noqa: E402  (the most serious first)
from checker.releases import version_key  # noqa: E402

FIRST = "0.3.0"  # its baselines are read by every later release, and the newest one's
DOUBTS = ("may have changed since: ", "can't be relied on: ")  # as `checker fleet` starts one
# Its other lines of how the server is now. Not those on what changed since the analysis before,
# or the number of gaps, which grows when a release looks at more.
STATE = (
    "high or critical findings: ",
    "hygiene and exposure: ",
    "threat packs: ",
    "can't tell now: ",
    "out of date: ",
)
# What a release meant to say, and the ones before it said otherwise: the check, its variant, the
# title and the band, that release, and why. Listed as meant, for baselines from before it, and
# doesn't fail.
MEANT = {
    (
        "logs.stopped",
        "audit_image",
        "The audit log ends once before this server's first start",
        "low",
    ): (
        "0.3.12",
        "low, in place of a high finding for the same line (John, 2026-12-27; docs/scoring.md)",
    ),
    (
        "software.packages",
        "unseen",
        "Packages the baseline couldn't show",
        "low",
    ): (
        "0.3.14",
        "low, in place of the same low finding that said they were installed since the baseline"
        " (John, 2026-12-31; docs/checks.md)",
    ),
}
# These differ between two checks of one server, whatever checks it.
PASSING = ("pid:", "boot:")


def about(finding: dict) -> tuple:
    """What a finding is of, without what differs from one check to the next. For a group listed
    only in part, its summary too, which says how many there are."""
    entities = sorted(e for e in finding["entities"] if not e.startswith(PASSING))
    more = "" if finding["entities_complete"] else finding["summary"]
    return finding["check"], finding["variant"], finding["title"], tuple(entities), more


def weight(finding: dict) -> tuple[int, float]:
    return -BANDS.index(finding["band"]), finding["ratio"] or 0.0


def unmatched(these: list[dict], those: list[dict]) -> list[dict]:
    """The findings of `these` that `those` has no finding for, each used once, of the same thing
    and at least its weight."""
    left: dict[tuple, list[tuple]] = {}
    for finding in those:
        left.setdefault(about(finding), []).append(weight(finding))
    out = []
    for finding in sorted(these, key=weight, reverse=True):
        mine = weight(finding)
        heavier = [
            w for w in left.get(about(finding), []) if w[0] >= mine[0] and w[1] >= mine[1] * 0.999
        ]
        if heavier:
            left[about(finding)].remove(min(heavier))
        else:
            out.append(finding)
    return out


def state(fleet: str) -> list[str]:
    """What the fleet page says of how its one server is now. A doubt's start goes by the band, so
    it's left out."""
    lines = [line.strip() for line in fleet.splitlines()]
    return [line.removeprefix(d) for line in lines for d in DOUBTS if line.startswith(d)] + [
        line for line in lines if line.startswith(STATE)
    ]


def meant(finding: dict, version: str) -> str | None:
    """Why a finding that a baseline from this older release brings is meant to be there, if it
    is."""
    what = (finding["check"], finding["variant"], finding["title"], finding["band"])
    since, why = MEANT.get(what, (version, None))
    return why if version_key(version) < version_key(since) else None


def told(new: dict, old: dict, new_fleet: str, old_fleet: str, version: str) -> list[str]:
    """What an update would tell someone of a server that hasn't changed: `new` is this checkout's
    report, `old` that older version's, both against the same baseline."""
    out = [
        f"{f['band']}, {f['check']}: {f['title']}: {f['summary'][:200]}"
        for f in unmatched(new["findings"], old["findings"])
        if not meant(f, version)
    ]
    before, after = old["score"], new["score"]
    if after["log_odds"] > before["log_odds"] + 0.01:
        out.append(f"the estimate: {before['probability']:.1%} to {after['probability']:.1%}")
    chains = {c["title"] for c in before["chains"]}  # each at most once
    out += [f"a chain: {c['title']}" for c in after["chains"] if c["title"] not in chains]
    out += [f"a check that didn't run: {c}" for c in new["checks_not_run"]]
    if new["bundle"]["status"] != "complete":
        out.append(f"its collection was {new['bundle']['status']}")
    if not new["baseline_id"] or new["baseline_id"] != old["baseline_id"]:
        out.append(f"not the same baseline: {old['baseline_id']}, {new['baseline_id']}")
    out += [f"a note: {n}" for n in new["notes"] if n not in old["notes"]]
    known = state(old_fleet)
    out += [f"on the fleet page: {line}" for line in state(new_fleet) if line not in known]
    if f"vm  {after['band']}" not in new_fleet:
        out.append(f"the fleet page doesn't show the result: {new_fleet[:300]!r}")
    return out


class Checker:
    """One version of the tool, with files of its own: a release's program, or this checkout."""

    def __init__(self, folder: Path, program: Path | None) -> None:
        self.command = [str(program)] if program else [sys.executable, "-P", "-m", "checker"]
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("CHECKER", "PYTHON"))}
        self.env |= {
            "HOME": str(folder),
            "XDG_CONFIG_HOME": str(folder),
            "CHECKER_HOME": str(folder / "home"),
        }
        if program is None:
            self.env["PYTHONPATH"] = str(ROOT)
        self.folder = folder

    def __call__(self, *words: object) -> str:
        done = subprocess.run(  # noqa: S603
            [*self.command, *map(str, words)],
            env=self.env,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=900,
        )
        if done.returncode:
            raise RuntimeError(f"checker {words[0]}: {(done.stdout + done.stderr)[-1500:]}")
        return done.stdout

    def check(self) -> dict:
        """The report of a check of the server now."""
        self("collect", "vm")
        self("analyze", "vm")
        return self.report()

    def report(self) -> dict:
        """The report of the newest stored check, analysed again if an older version did it."""
        report = self.folder / "report.json"
        report.unlink(missing_ok=True)
        self("report", "vm", "--format", "json", "--plain", "--output", report)
        return json.loads(report.read_text())["hosts"][0]


def prove(distro: str, programs: dict[str, Path], controller: str, work: Path) -> bool:
    began = time.monotonic()

    def say(words: str) -> None:
        print(f"[{distro} {time.monotonic() - began:4.0f}s] {words}", flush=True)

    def score(report: dict) -> str:
        return f"{100 * report['score']['probability']:.1f}%, {len(report['findings'])} findings"

    good = True
    machine = node = None
    key = work / "key"
    try:
        subprocess.run(  # noqa: S603
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],  # noqa: S607
            check=True,
        )
        public = key.with_suffix(".pub").read_text().strip()
        machine = local_vm.start(distro, run_label(distro), public)
        node = Node(machine.address, key, work / "known")
        node.wait(600)
        script = setup_script(distro, controller, public)
        done = node.run("bash -s", timeout=setup_timeout(distro), input=script)
        for line in setup_notes(done.stderr):
            say(line)
        if done.returncode:
            raise RuntimeError(f"its setup failed: {done.stderr[-800:]}")
        say("set up")
        host_key = node.out("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub").split()[1]
        old = {}
        for version, program in programs.items():
            folder_of = work / version
            (folder_of / "home").mkdir(parents=True, mode=0o700)
            old[version] = checker = Checker(folder_of, program)
            checker("init", "--advisor", "off")
            checker(
                *("hosts", "add", "vm", "--address", machine.address, "--user", "scanner"),
                *("--auth", "key", "--key", key, "--sudo", "nopasswd", "--no-port-scan"),
            )
            checker("trust", "vm", "--expect", host_key)
            say(f"{version}'s first check: {score(checker.check())}")
            checker("baseline", "accept", "vm", "--reason", "proof")
        # What a start makes again (/run, devices) is part of what a check reads.
        boot = node.out("cat /proc/sys/kernel/random/boot_id")
        node.run("systemd-run --on-active=2 systemctl reboot")
        node.close()
        for _ in range(60):
            time.sleep(5)
            node.wait(300)
            if node.out("cat /proc/sys/kernel/random/boot_id") not in ("", boot):
                break
        else:
            raise RuntimeError("it didn't restart")
        # Whatever starts late has started: only the check that comes second would see it.
        node.run("timeout 180 systemctl is-system-running --wait", timeout=240)
        for version, checker in old.items():
            before = checker.check()
            fleet = checker("fleet")
            shutil.copytree(work / version, work / f"{version}-updated", symlinks=True)
            updated = Checker(work / f"{version}-updated", None)
            for what, give in (("that check", updated.report), ("a new check", updated.check)):
                after = give()
                new = told(after, before, updated("fleet"), fleet, version)
                good = good and not new
                say(
                    f"with {version}'s baseline: {score(before)} by {version}, {score(after)} by"
                    f" this code from {what}: {'FAILED' if new else 'nothing new'}"
                )
                for line in new:
                    say(f"  NEW {line}")
                for f in unmatched(after["findings"], before["findings"]):
                    if why := meant(f, version):
                        say(f"  meant: {f['band']}, {f['check']}: {f['title']}: {why}")
                for f in unmatched(before["findings"], after["findings"]):
                    say(f"  gone, or weighs less: {f['band']}, {f['check']}: {f['title']}")
    except Exception:  # noqa: BLE001 - one system's trouble mustn't hide another's
        good = False
        say(f"FAILED, it stopped:\n{traceback.format_exc()[-1800:]}")
        if machine:
            with contextlib.suppress(Exception):
                say(f"its console: {machine.last_words()}")
    finally:
        if node:
            with contextlib.suppress(Exception):
                node.close()
        if machine:
            with contextlib.suppress(Exception):  # main removes whatever is left
                machine.remove()
    return good


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("systems", nargs="*", metavar="SYSTEM", help=" ".join(local_vm.IMAGES))
    parser.add_argument("--from", dest="versions", action="append", metavar="VERSION")
    parser.add_argument("--at-once", type=int, help="how many servers run at the same time")
    asked = parser.parse_args()
    systems = list(dict.fromkeys(asked.systems)) or list(local_vm.IMAGES)
    if unknown := set(systems) - set(local_vm.IMAGES):
        parser.error(f"no such system: {', '.join(sorted(unknown))}")
    for stop in (signal.SIGTERM, signal.SIGHUP):  # stopped, or its terminal closed
        signal.signal(stop, lambda *_: sys.exit(1))
    versions = asked.versions or [
        FIRST,
        json.loads(fetched(LATEST))["tag_name"].removeprefix("v"),
    ]
    controller = local_vm.get_ready(systems)
    # A short name: ssh's shared connection is a socket in here, whose path has a length limit.
    with tempfile.TemporaryDirectory(prefix="cc-", dir="/tmp") as folder:  # noqa: S108
        work = Path(folder)
        programs = {}
        for version in dict.fromkeys(versions):
            (work / version).mkdir()
            programs[version] = installed(version, work / version)

        def one(system: str) -> bool:
            (work / system).mkdir()
            return prove(system, programs, controller, work / system)

        pool = ThreadPoolExecutor(local_vm.at_once(systems, asked.at_once))
        try:
            good = list(pool.map(one, systems))
        except (KeyboardInterrupt, SystemExit):
            # Stopped: the servers go now, not when they're done. Nothing cuts that short.
            for stop in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                signal.signal(stop, signal.SIG_IGN)
            local_vm.remove_started()
            shutil.rmtree(work, ignore_errors=True)
            os._exit(1)
        local_vm.remove_started()
    for system, fine in zip(systems, good, strict=True):
        print(f"{system}: {'passed' if fine else 'FAILED'}")
    return 0 if all(good) else 1


if __name__ == "__main__":
    sys.exit(main())
