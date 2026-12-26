"""Proof that an update keeps what's there: what 1.0.0 promises (John, 2026-12-26).

For each older release given, it installs that release as published (the wheel and the dependency
versions it lists), and with it sets everything up against a server of its own, a throwaway
container: the server, settings, a whitelist, an account for the web page, a baseline and a second
check. Then this checkout takes over the same files, as an update does, and everything has to be
there and still work, with nothing done by hand.

Run by hand before a release, not in CI. It needs Docker, uv and the internet, costs nothing, and
takes about two minutes:

    python tests/integration/update_proof.py              # the first final release of each series
    python tests/integration/update_proof.py 0.3.10       # or only these

It doesn't cover the update service that swaps the program (install_proof.py's `update` route
does), a store on PostgreSQL, or the AI advisor's stored answers."""

from __future__ import annotations

import hashlib
import html
import http.cookiejar
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELEASES = "https://github.com/john-c-houser-tech/compromise-checker/releases/download"
VERSIONS = ["0.1.2", "0.2.0", "0.3.0"]
IMAGE = "compromise-checker-update-proof"
SERVER = """FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \\
    --no-install-recommends openssh-server sudo python3 > /dev/null && mkdir -p /run/sshd \\
 && useradd -m -s /bin/sh checks \\
 && echo 'checks ALL=(root) NOPASSWD: /usr/bin/python3 -I -B -' > /etc/sudoers.d/checks \\
 && chmod 440 /etc/sudoers.d/checks
CMD ["/usr/sbin/sshd", "-D", "-e"]
"""
PASSWORD = "Correct-horse-77-battery"  # of an account that lasts as long as the proof
SETTINGS = {"retention_days": "45", "stale_after_days": "5", "prior": "0.03"}
HIDDEN = ("account.uid0", "the-second-root")
WHITELIST = """rules:
  - id: the-second-root
    match:
      check: account.uid0
      account: toor
    reason: "Made for the update proof."
    owner: proof
    expires: never
"""


def sh(*command, env: dict | None = None, text: str = "", okay: bool = True) -> str:
    done = subprocess.run(  # noqa: S603
        [str(c) for c in command], env=env, input=text, capture_output=True, text=True, timeout=300
    )
    if okay and done.returncode:
        raise RuntimeError(f"{' '.join(map(str, command))}\n{done.stdout}{done.stderr}")
    return done.stdout


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def fetched(version: str, name: str, digest: str | None, to: Path) -> Path:
    with urllib.request.urlopen(f"{RELEASES}/v{version}/{name}", timeout=60) as answer:  # noqa: S310
        body = answer.read()
    if digest is not None and hashlib.sha256(body).hexdigest() != digest:
        raise RuntimeError(f"{name} of {version} isn't what its release.json says")
    path = to / name
    path.write_bytes(body)
    return path


def installed(version: str, work: Path) -> Path:
    """That release's own `checker`, with the dependency versions it was published with."""
    files = json.loads(fetched(version, "release.json", None, work).read_text())["files"]
    wheel = next(name for name in files if name.endswith(".whl"))
    for name in (wheel, "requirements.lock"):
        fetched(version, name, files[name]["sha256"], work)
    venv = work / "venv"
    sh("uv", "venv", "-q", "--python", "3.12", venv)
    pip = ["uv", "pip", "install", "-q", "--python", venv / "bin" / "python"]
    sh(*pip, "--require-hashes", "--only-binary", ":all:", "-r", work / "requirements.lock")
    sh(*pip, "--no-deps", work / wheel)
    return venv / "bin" / "checker"


class Page:
    """The web page as one version serves it, and a browser of one person."""

    def __init__(self, checker: list, env: dict) -> None:
        self.port = free_port()
        self.at = f"http://127.0.0.1:{self.port}"
        self.log = tempfile.TemporaryFile("w+")
        self.server = subprocess.Popen(  # noqa: S603
            [*map(str, checker), "web", "--bind", f"127.0.0.1:{self.port}"],
            env=env,
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )
        jar = urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        self.browser = urllib.request.build_opener(urllib.request.ProxyHandler({}), jar)

    def __enter__(self) -> Page:
        for _ in range(60):
            try:
                self.get("/login")
                return self
            except OSError:
                time.sleep(0.5)
        self.__exit__()
        raise RuntimeError("the web page didn't start:\n" + self.said())

    def __exit__(self, *_) -> None:
        self.server.terminate()
        self.server.wait(20)

    def said(self) -> str:
        self.log.seek(0)
        return self.log.read()

    def get(self, path: str) -> str:
        with self.browser.open(self.at + path, timeout=30) as answer:
            return html.unescape(answer.read().decode())

    def post(self, path: str, **fields: str) -> str:
        form = self.get(path)
        token = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', form)
        fields["csrfmiddlewaretoken"] = token.group(1) if token else ""
        request = urllib.request.Request(  # noqa: S310 - this machine's own page
            self.at + path, urllib.parse.urlencode(fields).encode(), {"Referer": self.at + path}
        )
        with self.browser.open(request, timeout=30) as answer:
            return answer.geturl()


class Proof:
    def __init__(self, version: str) -> None:
        self.version = version
        self.passed = 0
        self.failed: list[str] = []

    def checks(self, what: str, true: bool, shown: object = "") -> None:
        if true:
            self.passed += 1
        else:
            self.failed.append(f"{what}\n      {str(shown)[-1500:]}")

    def run(self, work: Path) -> None:
        old = installed(self.version, work)
        new = [sys.executable, "-P", "-m", "checker"]
        home = work / "home"
        home.mkdir(mode=0o700)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("CHECKER", "PYTHON"))}
        env |= {"CHECKER_HOME": str(home), "XDG_CONFIG_HOME": str(work), "HOME": str(work)}
        now = {**env, "PYTHONPATH": str(ROOT)}
        key, port = work / "key", free_port()
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
        box = sh("docker", "run", "-d", "--rm", "-p", f"127.0.0.1:{port}:22", IMAGE).strip()
        try:
            inside = ("docker", "exec", "-i", box, "sh", "-c")
            sh(
                *inside,
                "install -d -m 700 -o checks -g checks /home/checks/.ssh"
                " && install -m 600 -o checks -g checks /dev/stdin"
                " /home/checks/.ssh/authorized_keys",
                text=key.with_suffix(".pub").read_text(),
            )
            host_key = sh(*inside, "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub").split()[1]
            self.set_up(
                lambda *a: sh(old, *a, env=env), old, env, home, key, port, host_key, inside
            )
            self.take_over(lambda *a, **k: sh(*new, *a, env=now, **k), new, now, work, inside)
        finally:
            sh("docker", "rm", "-f", box, okay=False)

    def set_up(self, checker, old, env, home, key, port, host_key, inside) -> None:
        """With the older release, as someone would."""
        checker("init", "--advisor", "off")
        for name, value in SETTINGS.items():
            checker("config", "set", name, value)
        checker(
            *("hosts", "add", "web-1", "--address", "127.0.0.1", "--port", port, "--group", "web"),
            *("--user", "checks", "--auth", "key", "--key", key, "--sudo", "nopasswd"),
        )
        if "port-scan" in checker("hosts", "--help"):  # slow, and says nothing of an update
            checker("hosts", "port-scan", "web-1", "off")
        checker("trust", "web-1", "--expect", host_key)
        rules = home / "whitelist" / "groups"
        rules.mkdir(parents=True, mode=0o700)
        (rules / "web.yaml").write_text(WHITELIST)
        checker("collect", "web-1")
        checker("analyze", "web-1")
        # An account the whitelist allows, then a second check: the baseline is the first.
        sh(*inside, "useradd -o -u 0 -g 0 -M -s /bin/sh toor")
        checker("collect", "web-1")
        checker("analyze", "web-1")
        with Page([old], env) as page:
            link = re.search(r"/s/\S+", page.said())
            assert link, page.said()
            page.post(link.group(0), username="proof", password=PASSWORD, password2=PASSWORD)
        self.before = self.facts(checker)

    def facts(self, checker) -> dict:
        report = json.loads(self.plain_report(checker))["hosts"][0]
        shown = checker("config", "show")
        return {
            "servers": checker("hosts", "list"),
            "settings": {n: re.search(rf"^\s+{n} = (\S+)", shown, re.M).group(1) for n in SETTINGS},
            "checks stored": sorted(
                re.findall(r"web-1-\d{8}T\d{6}Z-\w+", checker("bundle", "list"))
            ),
            "baseline": report["baseline_id"],
            "hidden": sorted(
                (f["check"], f["suppressed_by"]["rule"]) for f in report["suppressed"]
            ),
            "report": report,
        }

    def plain_report(self, checker) -> str:
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "report.json"
            checker("report", "web-1", "--format", "json", "--plain", "--output", out)
            return out.read_text()

    def take_over(self, checker, new, env, work, inside) -> None:
        """With this checkout, on the same files, with nothing done to them first."""
        was = self.before
        self.checks(
            "the older release hid the finding its rule names",
            HIDDEN in was["hidden"],
            was["hidden"],
        )
        self.checks("it had two checks", len(was["checks stored"]) == 2, was["checks stored"])
        for bundle in was["checks stored"]:
            said = checker("bundle", "verify", bundle, okay=False)
            self.checks("a stored check still proves unchanged", "OK" in said.upper(), said)
        # An older analysis is made again when a page or a report needs it, by itself.
        now = self.facts(checker)
        for name in ("servers", "settings", "checks stored", "baseline"):
            self.checks(f"{name}: as they were", now[name] == was[name], (was[name], now[name]))
        self.checks(
            "the settings are the ones set",
            now["settings"]["retention_days"] == "45",
            now["settings"],
        )
        self.checks(
            "the whitelist still hides what it hid",
            set(was["hidden"]) <= set(now["hidden"]),
            (was["hidden"], now["hidden"]),
        )
        valid = checker("whitelist", "check", okay=False)
        self.checks("the whitelist is still valid", "is valid" in valid, valid)

        with Page(new, env) as page:
            self.checks("no new first account is offered", "/s/" not in page.said(), page.said())
            page.post("/login", username="proof", password=PASSWORD)
            fleet = page.get("/")
            self.checks("the same person signs in, and sees the server", "web-1" in fleet, fleet)
            for path in ("/hosts/web-1", "/hosts/web-1/findings", "/manage/server?host=web-1"):
                try:
                    shown = page.get(path)
                except urllib.error.HTTPError as exc:
                    shown = f"{exc.code}"
                self.checks(f"{path} opens", "web-1" in shown, shown)

        # The next check needs no new key, trust or password, and compares with the old baseline.
        sh(*inside, "useradd -M newcomer")
        checker("collect", "web-1")
        found = checker("analyze", "web-1")
        after = self.facts(checker)
        self.checks("it checks the server again", len(after["checks stored"]) == 3, after)
        self.checks("against the baseline from before", after["baseline"] == was["baseline"], after)
        self.checks("and sees what's new since", "newcomer" in found, found)
        self.checks("with the rule still in effect", HIDDEN in after["hidden"], after["hidden"])


def prove(version: str) -> Proof:
    proof = Proof(version)
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="cc-update-") as folder:
        try:
            proof.run(Path(folder))
        except Exception as exc:  # noqa: BLE001 - one version's trouble mustn't hide another's
            proof.failed.append(f"it stopped: {exc}")
    print(
        f"from {version}: {proof.passed} passed, {len(proof.failed)} failed"
        f" ({time.monotonic() - started:.0f}s)"
    )
    for failure in proof.failed:
        print(f"  FAILED {failure}")
    return proof


def main(versions: list[str]) -> int:
    sh("docker", "build", "-q", "-t", IMAGE, "-", text=SERVER)
    with ThreadPoolExecutor(4) as pool:
        proofs = list(pool.map(prove, versions or VERSIONS))
    return 1 if any(p.failed for p in proofs) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
