"""Proof that an update keeps what's there: what 1.0.0 promises (John, 2026-12-26).

For each older release given, it installs that release as published (the wheel and the dependency
versions it lists), and with it sets everything up against a server of its own, a throwaway
container: the server, settings, a whitelist, an account for the web page with two-factor sign-in,
two checks and an accepted baseline, and, where the release has them, a saved password. Then this
checkout takes over the same files, as an update does, and everything has to be there and still
work, with nothing done by hand.

Run by hand before a release, not in CI. It needs Docker, uv and the internet, costs nothing, and
takes about two minutes:

    python tests/integration/update_proof.py              # an early release of each series, and
                                                          # the newest one
    python tests/integration/update_proof.py 0.3.10       # or only these

Its servers are gone at the end. The Docker image they start from stays, for the next run (`docker
rmi compromise-checker-update-proof`). After a run that was killed, `docker ps --filter
label=compromise-checker-update-proof` finds what's left.

It doesn't cover the update service that swaps the program (install_proof.py's `update` route
does), a store on PostgreSQL, the AI advisor's stored answers, the daily check's timer, other
accounts and their roles, threat packs and their keys, or a password in the system's keyring."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import http.cookiejar
import json
import os
import re
import signal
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

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from checker.releases import read_manifest  # noqa: E402  (this checkout's, in a worktree too)

RELEASES = "https://github.com/john-c-houser-tech/compromise-checker/releases/download"
LATEST = "https://api.github.com/repos/john-c-houser-tech/compromise-checker/releases/latest"
VERSIONS = ["0.1.2", "0.2.0", "0.3.0"]  # and the newest one
IMAGE = "compromise-checker-update-proof"
SERVER = """FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \\
    --no-install-recommends openssh-server sudo python3 > /dev/null && mkdir -p /run/sshd \\
 && useradd -m -s /bin/sh checks && useradd -m -s /bin/sh typed \\
 && echo 'checks,typed ALL=(root) NOPASSWD: /usr/bin/python3 -I -B -' > /etc/sudoers.d/checks \\
 && chmod 440 /etc/sudoers.d/checks
CMD ["/usr/sbin/sshd", "-D", "-e"]
"""
PASSWORD = "Correct-horse-77-battery"  # of an account that lasts as long as the proof
REASON = "The second root is meant to be there."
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


def fetched(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as answer:  # noqa: S310 - GitHub's, over https
        return answer.read()


def installed(version: str, work: Path) -> Path:
    """That release's own `checker`, with the dependency versions it was published with, once its
    signature and its files have been checked."""
    at = f"{RELEASES}/v{version}"
    files = read_manifest(
        fetched(f"{at}/release.json"), fetched(f"{at}/release.json.minisig")
    ).files
    wheel = next(name for name in files if name.endswith(".whl"))
    for name in (wheel, "requirements.lock"):
        body = fetched(f"{at}/{name}")
        if hashlib.sha256(body).hexdigest() != files[name].sha256:
            raise RuntimeError(f"{name} of {version} isn't what its release.json says")
        (work / name).write_bytes(body)
    venv = work / "venv"
    sh("uv", "venv", "-q", "--python", "3.12", venv)
    pip = ["uv", "pip", "install", "-q", "--python", venv / "bin" / "python"]
    sh(*pip, "--require-hashes", "--only-binary", ":all:", "-r", work / "requirements.lock")
    sh(*pip, "--no-deps", work / wheel)
    return venv / "bin" / "checker"


def code_at(secret: str, step: int) -> str:
    """What an authenticator app shows for this key in that half minute (RFC 6238)."""
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.digest(key, step.to_bytes(8, "big"), "sha1")
    start = digest[-1] & 15
    return f"{(int.from_bytes(digest[start : start + 4], 'big') & 0x7FFFFFFF) % 10**6:06}"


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
        try:
            for _ in range(60):
                try:
                    self.get("/login")
                    return self
                except OSError:
                    time.sleep(0.5)
            raise RuntimeError("the web page didn't start:\n" + self.said())
        except BaseException:
            self.__exit__()
            raise

    def __exit__(self, *_) -> None:
        self.server.terminate()
        try:
            self.server.wait(20)
        except subprocess.TimeoutExpired:
            self.server.kill()
            self.server.wait()

    def said(self) -> str:
        self.log.seek(0)
        return self.log.read()

    def get(self, path: str) -> str:
        with self.browser.open(self.at + path, timeout=30) as answer:
            return html.unescape(answer.read().decode())

    def post(self, path: str, to: str = "", **fields: str) -> tuple[str, str]:
        """Fill in the form of the page at `path`: where that led, and what it shows."""
        token = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', self.get(path))
        fields["csrfmiddlewaretoken"] = token.group(1) if token else ""
        request = urllib.request.Request(  # noqa: S310 - this machine's own page
            self.at + (to or path),
            urllib.parse.urlencode(fields).encode(),
            {"Referer": self.at + path},
        )
        with self.browser.open(request, timeout=30) as answer:
            return answer.geturl(), html.unescape(answer.read().decode())


class Proof:
    def __init__(self, version: str) -> None:
        self.version = version
        self.passed = 0
        self.failed: list[str] = []
        self.secret, self.step = "", 0

    def code(self) -> str:
        """The app's code now, or the next one when this one has been used: each works once, and
        the page takes one that's half a minute early."""
        self.step = max(int(time.time() // 30), self.step + 1)
        return code_at(self.secret, self.step)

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
        box = sh(
            "docker", "run", "-d", "--rm", "--label", IMAGE, "-p", f"127.0.0.1:{port}:22", IMAGE
        ).strip()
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
        checker("trust", "web-1", "--expect", host_key)
        python = old.parent / "python"  # with -P: its own code, not the current folder's
        has = "import checker.credentials as c; print(hasattr(c, 'save_password'))"
        self.saves = sh(python, "-P", "-c", has, env=env).strip() == "True"
        if self.saves:  # a password given in the web page, for a server of its own
            checker(
                *("hosts", "add", "typed-1", "--address", "127.0.0.1", "--port", port),
                *("--user", "typed", "--auth", "password", "--password-source", "keyring"),
                *("--sudo", "nopasswd"),
            )
            hosts = home / "hosts.yaml"
            hosts.write_text(hosts.read_text().replace("keyring", "saved"))
            save = (
                "import sys; from checker.credentials import save_password;"
                " from checker.inventory import load_inventory;"
                " [h] = [h for h in load_inventory().hosts if h.name == 'typed-1'];"
                " save_password(h, sys.stdin.read())"
            )
            sh(python, "-P", "-c", save, env=env, text=PASSWORD)
            sh(*inside, "chpasswd", text=f"typed:{PASSWORD}\n")
            checker("trust", "typed-1", "--expect", host_key)
        if "port-scan" in checker("hosts", "--help"):  # slow, and says nothing of an update
            for name in ("web-1", *(["typed-1"] if self.saves else [])):
                checker("hosts", "port-scan", name, "off")
        rules = home / "whitelist" / "groups"
        rules.mkdir(parents=True, mode=0o700)
        (rules / "web.yaml").write_text(WHITELIST)
        checker("collect", "web-1")
        checker("analyze", "web-1")
        # An account the whitelist allows, then a second check, accepted as the baseline: the one
        # the tool would choose by itself is the first.
        sh(*inside, "useradd -o -u 0 -g 0 -M -s /bin/sh toor")
        checker("collect", "web-1")
        checker("baseline", "accept", "web-1", "--reason", REASON)
        checker("analyze", "web-1")
        with Page([old], env) as page:
            link = re.search(r"/s/\S+", page.said())
            assert link, page.said()
            page.post(link.group(0), username="proof", password=PASSWORD, password2=PASSWORD)
            page.post("/login", username="proof", password=PASSWORD)
            start = "/two-factor/start"
            _, shown = page.post("/two-factor/setup", start, confirm_password=PASSWORD)
            key_shown = re.search(r"this key in[^<]*<code>([A-Z2-7 ]+)</code>", shown)
            assert key_shown, shown
            self.secret = key_shown.group(1).replace(" ", "")
            _, shown = page.post("/two-factor/setup", "/two-factor/turn-on", code=self.code())
            self.recovery = re.findall(r"<li><code>([^<]+)</code></li>", shown)
            assert self.recovery, shown
        self.servers = yaml.safe_load((home / "hosts.yaml").read_text())
        self.before = self.facts(checker)

    def facts(self, checker) -> dict:
        report = json.loads(self.plain_report(checker))["hosts"][0]
        shown = checker("config", "show")
        accepted = [line for line in checker("baseline", "show", "web-1").splitlines() if line]
        return {
            "settings": {n: re.search(rf"^\s+{n} = (\S+)", shown, re.M).group(1) for n in SETTINGS},
            "checks stored": self.stored(checker),
            "baseline": report["baseline_id"],
            "baseline's reason": REASON in accepted[-1],
            "hidden": sorted(
                (f["check"], f["suppressed_by"]["rule"]) for f in report["suppressed"]
            ),
            "report": report,
        }

    def stored(self, checker) -> list[str]:
        return sorted(re.findall(r"web-1-\d{8}T\d{6}Z-\w+", checker("bundle", "list")))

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
        stored = was["checks stored"]
        self.checks("it had two checks", len(stored) == 2, stored)
        self.checks("the second was its baseline", was["baseline"] == stored[-1], was["baseline"])
        self.checks("with the reason given", was["baseline's reason"], was)

        # The web page first: it meets the analyses as the older release left them. A page is known
        # by something only it shows, since the sign-in page repeats the address asked for.
        with Page(new, env) as page:
            self.checks("no new first account is offered", "/s/" not in page.said(), page.said())
            at, _ = page.post("/login", username="proof", password=PASSWORD)
            self.checks("the same password is taken, then a code", "/two-factor" in at, at)
            page.post("/two-factor", code=self.code())
            self.pages(page, "with the same authenticator")
        with Page(new, env) as page:
            page.post("/login", username="proof", password=PASSWORD)
            page.post("/two-factor", code=self.recovery[0])
            fleet = page.get("/")
            self.checks("a recovery code from before works", "/hosts/web-1" in fleet, fleet)

        for bundle in stored:
            try:
                said = checker("bundle", "verify", bundle)
            except RuntimeError as exc:
                said = f"{exc}"
            whole = "Verified." in said and "FAIL" not in said
            self.checks("a stored check still proves unchanged", whole, said)
        # An older analysis is made again when a page or a report needs it, by itself.
        now = self.facts(checker)
        for name in ("settings", "checks stored", "baseline", "baseline's reason"):
            self.checks(f"{name}: as they were", now[name] == was[name], (was[name], now[name]))
        self.checks("the settings are the ones set", now["settings"] == SETTINGS, now["settings"])
        self.checks(
            "the whitelist still hides what it hid",
            set(was["hidden"]) <= set(now["hidden"]),
            (was["hidden"], now["hidden"]),
        )
        valid = checker("whitelist", "check", okay=False)
        self.checks("the whitelist is still valid", "is valid" in valid, valid)

        # The next check needs no new key, trust or password, and compares with the old baseline.
        sh(*inside, "useradd -M newcomer")
        checker("collect", "web-1")
        found = checker("analyze", "web-1")
        after = self.facts(checker)
        self.checks("it checks the server again", len(after["checks stored"]) == 3, after)
        self.checks("against the baseline from before", after["baseline"] == was["baseline"], after)
        self.checks("and sees what's new since", "newcomer" in found, found)
        self.checks("with the rule still in effect", HIDDEN in after["hidden"], after["hidden"])
        if self.saves:
            checker("collect", "typed-1")  # stops here if it asks for the password
            kept = checker("bundle", "list")
            self.checks("a saved password is still used", "typed-1-" in kept, kept)
        servers = yaml.safe_load((work / "home" / "hosts.yaml").read_text())
        self.checks("the servers are as they were", servers == self.servers, servers)

    def pages(self, page: Page, how: str) -> None:
        port = next(str(h["port"]) for h in self.servers["hosts"] if h["name"] == "web-1")
        for path, sign in (
            ("/", "/hosts/web-1"),
            ("/hosts/web-1", "At a glance"),
            ("/hosts/web-1/findings", "toor"),
            ("/manage/server?host=web-1", f'value="{port}"'),
        ):
            try:
                shown = page.get(path)
            except urllib.error.HTTPError as exc:
                shown = f"{exc.code}"
            there = sign in shown and "/logout" in shown
            self.checks(f"{path} opens, {how}", there, shown)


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
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))  # so the servers are taken down
    if not versions:
        newest = json.loads(fetched(LATEST))["tag_name"].removeprefix("v")
        versions = list(dict.fromkeys([*VERSIONS, newest]))
    sh("docker", "build", "-q", "-t", IMAGE, "-", text=SERVER)
    with ThreadPoolExecutor(4) as pool:
        proofs = list(pool.map(prove, versions))
    return 1 if any(p.failed for p in proofs) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
