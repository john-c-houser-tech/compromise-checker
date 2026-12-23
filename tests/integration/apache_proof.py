"""The Apache mod_rewrite pack (CVE-2024-38474) on real servers: each stage of a throwaway
Linode must be judged as the stage says. No exploit is run: the vulnerable Apache is an older
vendor build, pinned, the "uploaded" script is a harmless one put there by this proof and asked
for by its own address, and two log lines are written with the encoded question mark the flaw's
requests have.

Stages, each collected and analysed:

1. vulnerable: Apache at a build the pack calls vulnerable, nothing wrong on the server.
2. a site's own job: a CGI program leaves a Python process running, as some sites do. The pack
   raises that finding to its own weight, and no further.
3. attack: a script appears in the upload folder, answers a request, and leaves a shell behind
   it that is to run `id`. A second script is there too, asked for only through the log lines.
4. fixed, not restarted: the vendor's current Apache, the old one still running.
5. fixed, restarted.

What the pack adds is the exposure and the raise in stage 2. The attack's signs are the checker's
own, already high: the pack names them and leaves their weight as it is.

Stage 3 also holds down a limit: a script's request with an encoded question mark (`%3F`) after
its name isn't kept as a script's request, so `web.new_script_hit` sees only one asked for
without it. The flaw's own requests carry the file's path as the rewrite has it too, and that
isn't mapped to the file either.

Not covered: the flaw itself, whether a server's RewriteRules are unsafe (the checker can't
tell), and the raise of a deploy's low `files.web` finding.

The pack is read as a file; its signature isn't checked here. The servers are deleted afterwards.

    python tests/integration/apache_proof.py --pack PATH/PACK.yaml          # the plan, no servers
    python tests/integration/apache_proof.py --pack PATH/PACK.yaml --go     # the run

Costs about a cent a server: each run needs its own OK.
"""

from __future__ import annotations

import argparse
import asyncio
import math
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import asyncssh
import detection_proof as detection
import readonly_proof as proof

from checker.analysis import snapshot_of
from checker.assess import analyze
from checker.checks import COMPROMISE, parse_time
from checker.evidence import Store, database_file, initialise, load_config, load_identity
from checker.inventory import Host
from checker.packs.format import read
from checker.scoring import BAND_RATIOS, logit, ratio

PACK_ID = "apache-2024-07"
UPLOADS = "/var/www/html/uploads"
SHELL = f"{UPLOADS}/cc-proof-shell.cgi"  # asked for by its own address
HIDDEN = f"{UPLOADS}/cc-proof-hidden.cgi"  # asked for only as the flaw does
LEFT = "sleep 3600; id"  # what the shell left behind runs
NETWORK = "198.51.100.0/24"  # where the log lines say their requests came from
SIGNS = ("web.worker_child", "files.web", "web.new_script_hit")

QUIET_APT = r"""
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_SUSPEND=1  # Ubuntu's needrestart would restart the Apache we mean to leave
APT='apt-get -y -q -o DPkg::Lock::Timeout=300'
systemctl disable --now unattended-upgrades apt-daily.timer apt-daily-upgrade.timer || true
"""
# Rocky's mirrors hold the current builds only; the older one comes from its archive, its
# signature checked with the key the image has. Without its suggested packages: the current
# mod_http2 can't be loaded into an Apache this old, which then doesn't start.
VAULT = "https://dl.rockylinux.org/vault/rocky/9.4/AppStream/x86_64/os/"


@dataclass(frozen=True)
class Scenario:
    name: str
    distro: str
    vulnerable: str  # the build installed first
    install: str
    fix: str  # the current build, the old one left running
    conf: str  # where a configuration file of our own goes
    unit: str
    account: str
    log: str


def ubuntu(name: str, distro: str, version: str) -> Scenario:
    names = ("apache2", "apache2-bin", "apache2-data", "apache2-utils")
    pinned = " ".join(f"{n}={version}" for n in names)
    return Scenario(
        name,
        distro,
        version,
        # The setup's nginx holds port 80.
        QUIET_APT
        + "systemctl disable --now nginx\n"
        + "$APT update\n"
        + f"$APT install --allow-downgrades {pinned}\n"
        + "a2enmod -q cgid\n",
        QUIET_APT
        + "printf '#!/bin/sh\\nexit 101\\n' > /usr/sbin/policy-rc.d\n"
        + "chmod +x /usr/sbin/policy-rc.d\n"
        + f"$APT install {' '.join(names)}\n"
        + "rm -f /usr/sbin/policy-rc.d\n",
        "/etc/apache2/conf-enabled/cc-proof.conf",
        "apache2",
        "www-data",
        "/var/log/apache2/access.log",
    )


ROCKY = "2.4.57-8.el9"
SCENARIOS = {
    "ubuntu22": ubuntu("ubuntu22", "ubuntu22.04", "2.4.52-1ubuntu4"),
    "ubuntu24": ubuntu("ubuntu24", "ubuntu24.04", "2.4.58-1ubuntu8"),
    "rocky9": Scenario(
        "rocky9",
        "rocky9",
        ROCKY,
        "systemctl disable --now nginx\n"
        f"dnf -y -q --repofrompath=ccold,{VAULT} --setopt=ccold.gpgcheck=1"
        " --setopt=ccold.gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9"
        " --setopt=install_weak_deps=False install"
        f" httpd-{ROCKY} httpd-core-{ROCKY} httpd-tools-{ROCKY} httpd-filesystem-{ROCKY}\n",
        "dnf -y -q --setopt=tsflags=noscripts upgrade 'httpd*'\n",
        "/etc/httpd/conf.d/cc-proof.conf",
        "httpd",
        "apache",
        "/var/log/httpd/access_log",
    ),
}

# A site whose configuration runs CGI programs from its upload folder (a folder "permitted by
# the configuration", as the advisory has it), and a job of its own outside the web root.
SITE = r"""
mkdir -p @UPLOADS@ /usr/local/lib/cc-proof
chown @ACCOUNT@ @UPLOADS@
echo '<p>a site</p>' > /var/www/html/index.html
cat > @CONF@ <<'CONF'
<Directory @UPLOADS@>
    Options +ExecCGI
    AddHandler cgi-script .cgi
</Directory>
ScriptAlias /cc-jobs/ /usr/local/lib/cc-proof/
<Directory /usr/local/lib/cc-proof>
    Require all granted
</Directory>
CONF
cat > /usr/local/lib/cc-proof/report <<'JOB'
#!/usr/bin/python3 -I
import os, time
os.write(1, b"Content-Type: text/plain\n\nstarted\n")
if os.fork() == 0:
    os.setsid()
    for fd in (0, 1, 2):
        os.close(fd)
    time.sleep(3600)
JOB
chmod 755 /usr/local/lib/cc-proof/report
! command -v chcon >/dev/null || ! selinuxenabled 2>/dev/null \
    || chcon -t httpd_sys_script_exec_t /usr/local/lib/cc-proof/report
systemctl enable @UNIT@
systemctl restart @UNIT@
curl -fsS -o /dev/null http://127.0.0.1/index.html
"""
JOB = r"""
curl -fsS http://127.0.0.1/cc-jobs/report | grep -q started
sleep 1
pgrep -u @ACCOUNT@ -f cc-proof/report >/dev/null
"""
JOB_DONE = "pkill -u @ACCOUNT@ -f cc-proof/report\n"
# The scripts belong to the web account, as an upload's do. The shell waits, so it is there to see.
ATTACK = r"""
cat > @SHELL@ <<'CGI'
#!/bin/bash
printf 'Content-Type: text/plain\n\nran\n'
setsid sh -c '@LEFT@' </dev/null >/dev/null 2>&1 &
CGI
cat > @HIDDEN@ <<'CGI'
#!/bin/bash
printf 'Content-Type: text/plain\n\n'
CGI
chown @ACCOUNT@ @SHELL@ @HIDDEN@
chmod 755 @SHELL@ @HIDDEN@
! command -v chcon >/dev/null || ! selinuxenabled 2>/dev/null \
    || chcon -t httpd_sys_script_exec_t @SHELL@ @HIDDEN@
curl -fsS http://127.0.0.1/uploads/cc-proof-shell.cgi | grep -q ran
for path in /uploads/cc-proof-hidden.cgi /html@HIDDEN@; do
    echo "198.51.100.7 - - [$(date '+%d/%b/%Y:%H:%M:%S %z')]" \
        "\"GET $path%3F HTTP/1.1\" 200 12 \"-\" \"cc-proof\"" >> @LOG@
done
sleep 1
pgrep -u @ACCOUNT@ -f '@LEFT@' >/dev/null
"""


def fill(script: str, s: Scenario) -> str:
    for name, value in (
        ("UPLOADS", UPLOADS),
        ("SHELL", SHELL),
        ("HIDDEN", HIDDEN),
        ("ACCOUNT", s.account),
        ("CONF", s.conf),
        ("UNIT", s.unit),
        ("LOG", s.log),
        ("LEFT", LEFT),
    ):
        script = script.replace(f"@{name}@", value)
    return script


@dataclass
class Result:
    scenario: str
    passed: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    error: str | None = None


def facts(assessment: dict, requests: dict, at: datetime) -> dict:
    """What the claims are made on. A finding the whitelist explains, or that isn't a sign of
    compromise (a secrets file in a web root), isn't one of the pack's signs."""
    exposure = next(e for e in assessment["exposures"] if e["pack"] == PACK_ID)
    return {
        "exposure": exposure,
        "variants": {
            f.get("variant") for f in assessment["findings"] if f["check"] == "pack.exposure"
        },
        "signs": [
            f
            for f in assessment["findings"]
            if f["check"] in SIGNS and f["category"] == COMPROMISE and not f.get("suppressed_by")
        ],
        "score": assessment["score"],
        # What a detection of the pack's couldn't be judged on.
        "gaps": [g for g in assessment["coverage"]["gaps"] if g.startswith(f"pack {PACK_ID} ")],
        "requests": requests,  # counted per network: only those not kept as events
        "at": at,
    }


def named(seen: dict, check: str, entity: str) -> list[dict]:
    """The check's findings about one thing: "path:/var/www/…", "program:dash"."""
    return [f for f in seen["signs"] if f["check"] == check and entity in f["entities"]]


def programs(seen: dict, *names: str) -> list[dict]:
    """web.worker_child's findings about a program whose name starts with one of these."""
    wanted = tuple(f"program:{n}" for n in names)
    return [
        f
        for f in seen["signs"]
        if f["check"] == "web.worker_child" and any(e.startswith(wanted) for e in f["entities"])
    ]


def _all(held) -> bool:
    """Every one, and at least one: nothing found proves nothing."""
    held = list(held)
    return bool(held) and all(held)


def live(found: list[dict]) -> list[dict]:
    """Those of a process running now, not the audit log's of one that started."""
    return [f for f in found if f.get("variant") == "live"]


def claims_vulnerable(seen: dict, weight: float) -> list[tuple[str, bool]]:
    score = seen["score"]
    raised = logit(score.get("raised_prior") or score["prior"]) - logit(score["prior"])
    return [
        ("reads vulnerable", seen["exposure"]["status"] == "vulnerable"),
        ("exposed for all of the window", seen["exposure"]["share"] == 1),
        ("the package is a finding", "vulnerable" in seen["variants"]),
        ("the prior is raised as the pack says", abs(math.exp(raised) - weight) < 0.05),
        ("none of the pack's signs shows", not seen["signs"]),
    ]


def claims_job(seen: dict, weight: float) -> list[tuple[str, bool]]:
    jobs = programs(seen, "python")
    raised = min(weight, BAND_RATIOS["high"])  # one band over medium, at most
    return [
        ("the running job is a finding", bool(live(jobs))),
        ("raised to the pack's weight, no further", _all(ratio(f) == raised for f in jobs)),
        (
            "and says which pack raised it",
            _all(str(f.get("raised_by_pack")).startswith(PACK_ID) for f in jobs),
        ),
        ("nothing else is taken for a sign", len(jobs) == len(seen["signs"])),
        ("the pack's detections could all be judged", not seen["gaps"]),
    ]


def claims_attack(seen: dict, before: dict) -> list[tuple[str, bool]]:
    high = BAND_RATIOS["high"]
    shells = [f for f in live(programs(seen, "sh", "dash", "bash")) if LEFT in f["summary"]]
    files = named(seen, "files.web", f"path:{SHELL}")
    hits = named(seen, "web.new_script_hit", f"path:{SHELL}")
    return [
        ("the shell left running is a finding", bool(shells)),
        ("the uploaded script is a finding", bool(files)),
        ("the request it answered is a finding", bool(hits)),
        ("each is weighed high", _all(ratio(f) == high for f in shells + files + hits)),
        ("the second script is a finding", bool(named(seen, "files.web", f"path:{HIDDEN}"))),
        (
            "the two log lines were read, and not kept as a script's requests",
            sum(seen["requests"].get(NETWORK, {}).values()) == 2,
        ),
        (
            "known limit: a request with %3F isn't matched to its script",
            not named(seen, "web.new_script_hit", f"path:{HIDDEN}"),
        ),
        (
            "the score is higher than with the job alone",
            seen["score"]["log_odds"] > before["score"]["log_odds"],
        ),
        ("the pack's detections could all be judged", not seen["gaps"]),
    ]


def claims_fixed(seen: dict) -> list[tuple[str, bool]]:
    return [
        ("reads fixed", seen["exposure"]["status"] == "fixed"),
        ("no longer vulnerable", "vulnerable" not in seen["variants"]),
        ("the old Apache still running is a finding", "stale_code" in seen["variants"]),
        ("still counted as exposed", seen["exposure"]["exposed_until"] is None),
    ]


def claims_restarted(seen: dict, attacked: dict) -> list[tuple[str, bool]]:
    until = parse_time(seen["exposure"]["exposed_until"])
    slack = timedelta(minutes=1)  # the server's clock and this computer's
    return [
        ("reads fixed", seen["exposure"]["status"] == "fixed"),
        ("the old Apache is gone", "stale_code" not in seen["variants"]),
        (
            "the exposure ended after the attack",
            until is not None and attacked["at"] - slack <= until <= seen["at"] + slack,
        ),
        ("was exposed is said", "was_exposed" in seen["variants"]),
        (
            "the uploaded script is still a finding",
            bool(named(seen, "files.web", f"path:{SHELL}")),
        ),
        (
            "and the request it answered",
            bool(named(seen, "web.new_script_hit", f"path:{SHELL}")),
        ),
    ]


def expect(result: Result, stage: str, claims: list[tuple[str, bool]], seen: dict) -> None:
    signs = ", ".join(f"{f['check']} {ratio(f):g} ({f['summary'][:70]})" for f in seen["signs"])
    summary = (
        f"status {seen['exposure']['status']}, share {seen['exposure']['share']},"
        f" exposure findings {sorted(v for v in seen['variants'] if v)},"
        f" score {seen['score']['probability']:.3g} {seen['score']['band']}, signs [{signs}],"
        f" gaps {seen['gaps']}"
    )
    print(f"{result.scenario}: {stage}: {summary}")
    for claim, held in claims:
        (result.passed if held else result.failed).append(f"{stage}: {claim}")
    if not all(held for _, held in claims):
        result.failed.append(f"{stage}: saw {summary}")


async def prove(api, scenario: Scenario, pack, region: str, work: Path) -> Result:
    result = Result(scenario.name)
    root_key = asyncssh.generate_private_key("ssh-ed25519")
    scanner_key = asyncssh.generate_private_key("ssh-ed25519")
    key_file = work / f"{scenario.name}-scanner"
    scanner_key.write_private_key(key_file)
    label = proof.run_label(f"apache-{scenario.name}")
    try:
        node = await proof._create_server(
            api, label, proof.IMAGES[scenario.distro], region,
            root_key.export_public_key().decode().strip(),
        )  # fmt: skip
    except Exception as exc:
        result.error = f"could not create the server: {type(exc).__name__}: {exc}"
        return result
    print(f"{scenario.name}: created {label} (id {node['id']})")
    try:
        deadline = time.monotonic() + 600
        while node["status"] != "running":
            if time.monotonic() > deadline:
                raise TimeoutError("server did not start within 10 minutes")
            await asyncio.sleep(5)
            node = await asyncio.to_thread(api.get, node["id"])
        address = node["ipv4"][0]
        known = work / f"{scenario.name}-known_hosts"
        root = Host(name=f"{scenario.name}-root", address=address, user="root", sudo="root")
        await proof.wait_for_ssh(root, known, deadline)
        async with asyncssh.connect(
            address, username="root", client_keys=[root_key], known_hosts=str(known),
            agent_path=None, gss_host=None, config=None, keepalive_interval=30,
        ) as conn:  # fmt: skip
            controller = (await conn.run("echo $SSH_CLIENT", check=True, timeout=60)).stdout
            setup = proof.SETUP.replace("{controller}", controller.split()[0]).replace(
                "{scanner_key}", scanner_key.export_public_key().decode().strip()
            )
            await proof.set_up(conn, setup, scenario.name)
            home = work / f"{scenario.name}-home"
            # Access logs shared: web.new_script_hit has nothing to read without them.
            config, _ = initialise(home, web_access_logs=True)
            scanner = Host(
                name=scenario.name, address=address, user="scanner", auth="key",
                key_path=str(key_file), sudo="nopasswd",
            )  # fmt: skip

            async def shell(script: str) -> None:
                done = await conn.run(proof.strict(fill(script, scenario)), timeout=900)
                if done.exit_status != 0:
                    raise RuntimeError(f"on the server: {done.stderr[-600:]}")

            async def look() -> dict:
                await detection.collect(home, config, scanner, known)
                store = Store(database_file(home))
                try:
                    identity = load_identity(Path(config.identity_file))
                    recipients = load_config(home).recipients
                    assessment = analyze(
                        store, scenario.name, identity, recipients, packs=[pack],
                        whitelist=proof.proof_whitelist(home, scenario.name),
                    )  # fmt: skip
                    row = store.bundle(assessment["bundle_id"])
                    counted = snapshot_of(store, row, identity, recipients).live["web_requests"]
                    return facts(assessment, counted["requests_by_network"], datetime.now(UTC))
                finally:
                    store.close()

            weight = next(d.likelihood_ratio for d in pack.detections if d.check == SIGNS[0])
            await shell(scenario.install + SITE)
            clean = await look()
            expect(
                result,
                "vulnerable",
                claims_vulnerable(clean, pack.exposure.likelihood_ratio),
                clean,
            )

            await shell(JOB)
            job = await look()
            expect(result, "a site's own job", claims_job(job, weight), job)

            await shell(JOB_DONE + ATTACK)
            attacked = await look()
            expect(result, "attack", claims_attack(attacked, job), attacked)

            await shell(scenario.fix)
            seen = await look()
            expect(result, "fixed, not restarted", claims_fixed(seen), seen)

            await shell("systemctl restart @UNIT@\n")
            seen = await look()
            expect(result, "fixed, restarted", claims_restarted(seen, attacked), seen)
    except Exception as exc:
        result.error = f"{type(exc).__name__}: {exc}"
    finally:
        try:
            await asyncio.to_thread(api.delete, node["id"])
            print(f"{scenario.name}: deleted {label}")
        except Exception as exc:  # the end-of-run sweep tries again
            print(f"{scenario.name}: could not delete {label}: {exc}")
    return result


def report(results: list[Result]) -> bool:
    ok = True
    print()
    for r in results:
        good = bool(r.passed) and not r.failed and not r.error
        ok = ok and good
        print(f"=== {r.scenario}: {'PASS' if good else 'FAIL'}")
        if r.error:
            print(f"  error: {r.error}")
        for line in r.passed:
            print(f"  ok      {line}")
        for line in r.failed:
            print(f"  FAILED  {line}")
    return ok


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--pack", type=Path, required=True)
    parser.add_argument("--scenario", nargs="+", default=list(SCENARIOS), choices=list(SCENARIOS))
    parser.add_argument("--region", default="us-sea")
    parser.add_argument(
        "--go", action="store_true", help="create the servers (each run needs an OK)"
    )
    args = parser.parse_args()
    pack = read(args.pack.read_bytes())
    if pack.id != PACK_ID:
        print(f"not the Apache pack: {pack.id}", file=sys.stderr)
        return 2
    chosen = [SCENARIOS[n] for n in dict.fromkeys(args.scenario)]
    print(f"{pack.id} version {pack.version}: {len(chosen)} server(s), about {len(chosen)}¢")
    for s in chosen:
        print(f"  {s.name}: {s.distro}, Apache {s.vulnerable}, then the vendor's current one")
    if not args.go:
        print("Nothing created: add --go to run it.")
        return 0
    proof._cancel_on_sigterm()
    api = proof.Linode(proof.linode_token())
    await asyncio.to_thread(proof.sweep, api)
    good = False
    try:
        with tempfile.TemporaryDirectory(prefix="cc-apache-") as work:
            results = await asyncio.gather(
                *(prove(api, s, pack, args.region, Path(work)) for s in chosen)
            )
        good = report(results)  # before the last calls to Linode: one that fails can't lose it
    finally:
        await asyncio.to_thread(proof.sweep_run, api)
    mine = f"{proof.LABEL_PREFIX}{proof.RUN}-"
    left = [n["label"] for n in await asyncio.to_thread(api.tagged) if n["label"].startswith(mine)]
    if left:
        print(f"SERVERS LEFT RUNNING, delete them by hand: {', '.join(left)}")
    return 0 if good and not left else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    raise SystemExit(asyncio.run(main()))
