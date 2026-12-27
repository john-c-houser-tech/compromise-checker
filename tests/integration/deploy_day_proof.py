"""Deploy-day proof (plans/deploy-day-plan-2026-11-26.md, DD.1): what the tool says about an
ordinary deploy on a clean server.

For each distribution: a fresh Linode set up as the other proofs set one up, plus `ops`, an
administrator with sudo who has logged in before; automatic updates stopped; a first collection
(the baseline). Then, as `ops` through sudo: patching, PostgreSQL from its own repository, a
service account, an app with a service and a backup timer, a firewall rule, a site and a PHP-FPM
pool, a deploy user with a narrow sudo rule, and a reboot; after it, the deploy user logs in and
restarts the app, as a deploy tool would. A second collection is then judged three ways:

1. without notice: the report's medium and stronger contributors must all be the deploy's own
   steps (any score is allowed: decision 1);
2. with notice (tests/integration/deploy-whitelist.yaml added to the host's own layer, its window
   over the deploy): Low, using at most five rules (decision 2);
3. after `baseline accept` of the deploy's bundle and a third collection, with no notice: Low,
   and no finding about the deploy shown as new.

The patch step must have moved at least ten packages, or the run is inconclusive. The servers
are deleted afterwards. Costs Linode time: run only with John's approval.

    LINODE_TOKEN=… python tests/integration/deploy_day_proof.py [--distro ubuntu24.04 rocky9]
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import asyncssh
import detection_proof as detection
import golden
import readonly_proof as proof
import yaml

from checker.analysis import load_official
from checker.assess import analyze
from checker.baseline import accept, usable_bundles
from checker.checks import COMPROMISE
from checker.evidence import Store, database_file, initialise, load_config, load_identity
from checker.inventory import Host
from checker.official import summary as official_summary
from checker.official import verifier_for
from checker.whitelist import directory, read_layer
from checker.whitelist import load as whitelist_load

HERE = Path(__file__).resolve().parent
NOTICE = HERE / "deploy-whitelist.yaml"
DISTROS = ("ubuntu24.04", "rocky9")
MIN_PATCHED = 10  # fewer, and a current image made the patch step a test of nothing
RULE_LIMIT = 5  # rules the notice may use (decision 2)
MARGIN = timedelta(minutes=10)  # the window's slack either side of the deploy (clock drift)
BAND_RATIO = {"medium": 4}  # contributors this strong or stronger must be deploy steps

# Before the baseline, as root: the administrator who will run the deploy.
OPS_SETUP = r"""
set -eu
admin=$(getent group sudo >/dev/null && echo sudo || echo wheel)
useradd --create-home --shell /bin/bash --comment "Operations" --groups "$admin" ops
install -d -m 700 -o ops -g ops /home/ops/.ssh
printf '%s\n' '{ops_key}' > /home/ops/.ssh/authorized_keys
chown ops:ops /home/ops/.ssh/authorized_keys
chmod 600 /home/ops/.ssh/authorized_keys
echo 'ops ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/ops
chmod 440 /etc/sudoers.d/ops
visudo -cf /etc/sudoers.d/ops >/dev/null
"""

# The host layer: the proofs' own setup, and ops (made before the baseline, so explained).
OPS_RULE = {
    "id": "proof-ops-account",
    "match": {"check": "account.log_changes", "account": "ops"},
    "reason": "This proof creates ops, the administrator who makes the changes.",
    "owner": "compromise-checker proofs",
    "expires": "never",
}


def host_layer(home: Path, host: str) -> Path:
    proof.proof_whitelist(home, host)
    path = directory(home) / "hosts" / f"{host}.yaml"
    layer = yaml.safe_load(path.read_text(encoding="utf-8"))
    layer.setdefault("rules", []).append(OPS_RULE)
    path.write_text(yaml.safe_dump(layer, sort_keys=False), encoding="utf-8")
    read_layer(path)  # still a layer the tool takes
    return path


# How many packages the patch step will move, counted just before it (as ops).
PATCH_COUNT = {
    "ubuntu24.04": "sudo -n sh -c 'apt-get -o DPkg::Lock::Timeout=900 -o Acquire::ForceIPv4=true"
    " -o Acquire::Retries=3 update -q >/dev/null"
    ' && { apt-get -s full-upgrade | grep -c "^Inst " || true; }\'',
    # bash for pipefail: a failed repoquery must fail, not count 0.
    "rocky9": 'sudo -n bash -c \'set -o pipefail; dnf -q repoquery --upgrades --qf "%{name}"'
    " | sort -u | wc -l'",
}


def patch_count(output: str) -> int:
    """The count PATCH_COUNT printed (its last line), or why there is none."""
    last = output.split()[-1] if output.split() else ""
    if not last.isdigit():
        raise RuntimeError(f"counting the updates printed no number: {output[-300:]!r}")
    return int(last)


# Automatic updates off for the whole run, the reboot included (stopped timers come back at
# boot), so the patch step is the only thing that moves packages.
DISABLE_UPDATES = {
    "ubuntu24.04": "systemctl disable --now unattended-upgrades apt-daily.timer"
    " apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service 2>/dev/null; true",
    "rocky9": "systemctl disable --now dnf-makecache.timer dnf-automatic.timer 2>/dev/null; true",
}

# The shared setup starts a container (Docker on Ubuntu, Podman on Rocky) with no restart
# policy: the deploy's reboot would stop it and take its firewall rules with it, which isn't
# the deploy's doing. This proof has no use for them, so they go before the baseline.
NO_CONTAINERS = (
    "docker rm -f cc-proof-web >/dev/null 2>&1; podman rm -f cc-proof-pod >/dev/null 2>&1; true"
)

# The shared setup adds its audit rules with auditctl, which lasts until auditd next loads
# its rules (an update's restart of it, or a boot): then they are removed and not loaded
# again (high), the proof's doing and not the deploy's. A real server keeps them in rules.d.
# As demo_story.KEEP does: its own rules only (a rule loaded twice stops the load partway),
# and audit.rules rebuilt now, so the baseline already has it as it will be.
PERSIST_AUDIT = (
    "set -e; auditctl -l | grep -E 'key=cc-' > /etc/audit/rules.d/50-cc-proof.rules;"
    " augenrules >/dev/null 2>&1 || true"
)

# The deploy script is written to a file and run from there with no standard input: run as
# `bash -s`, every package tool and maintainer script it starts would read the rest of the
# script as its own input.
RUN_DEPLOY = (
    'sudo -n sh -c \'f=$(mktemp); cat >"$f"; bash "$f" </dev/null; s=$?; rm -f "$f"; exit $s\''
)

# The deploy, as root through ops's sudo, on standard input. Each step says when it failed.
DEPLOY = r"""
set -eu
cd /
export DEBIAN_FRONTEND=noninteractive UCF_FORCE_CONFFOLD=1 NEEDRESTART_MODE=a
fail() { echo "DEPLOY FAILED: $1" >&2; exit 1; }
web=$(id -u www-data >/dev/null 2>&1 && echo www-data || echo nginx)
if command -v apt-get >/dev/null 2>&1; then
    # Over IPv4, tried again, for every apt call (PGDG's script's own too): Linode's mirror has
    # timed out over IPv6 from a new server (readonly_proof.SETUP). In /run: gone at the reboot.
    printf 'Acquire::ForceIPv4 "true";\nAcquire::Retries "3";\n' > /run/cc-apt.conf
    export APT_CONFIG=/run/cc-apt.conf
    APT="apt-get -o DPkg::Lock::Timeout=900 -y -q"
    # A boot loader update must not stop on a disk the image no longer names.
    if dpkg -s grub-pc >/dev/null 2>&1; then
        echo 'grub-pc grub-pc/install_devices_empty boolean true' | debconf-set-selections
    fi
    $APT update >/dev/null || fail "patch (update)"
    $APT -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold full-upgrade \
        >/dev/null || fail patch
    $APT install postgresql-common >/dev/null || fail "vendor repository (postgresql-common)"
    /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y >/dev/null \
        || fail "vendor repository"
    $APT install postgresql-17 >/dev/null || fail "PostgreSQL"
    pg=postgresql
    pgbin=/usr/bin
    pg_hba=/etc/postgresql/17/main/pg_hba.conf
    nologin=/usr/sbin/nologin
    pool_dir=$(ls -d /etc/php/*/fpm/pool.d | head -1)
    site=/etc/nginx/sites-available/app
    ufw allow 443/tcp >/dev/null || fail firewall
else
    dnf -y -q upgrade >/dev/null || fail patch
    pgdg=https://download.postgresql.org/pub/repos/yum/reporpms/EL-9-x86_64
    dnf -y -q install "$pgdg/pgdg-redhat-repo-latest.noarch.rpm" >/dev/null \
        || fail "vendor repository"
    dnf -y -q module disable postgresql >/dev/null || fail "vendor repository (module)"
    dnf -y -q install postgresql17-server >/dev/null || fail "PostgreSQL"
    /usr/pgsql-17/bin/postgresql-17-setup initdb >/dev/null || fail "PostgreSQL (initdb)"
    pg=postgresql-17
    pgbin=/usr/pgsql-17/bin
    pg_hba=/var/lib/pgsql/17/data/pg_hba.conf
    nologin=/sbin/nologin
    pool_dir=/etc/php-fpm.d
    site=/etc/nginx/conf.d/app.conf
    { firewall-cmd -q --permanent --add-service=https && firewall-cmd -q --reload; } \
        || fail firewall
fi
systemctl enable --now "$pg" >/dev/null 2>&1 || fail "PostgreSQL (start)"

# The app's service account and database.
useradd --system --no-create-home --shell "$nologin" appsvc || fail "service account"
runuser -u postgres -- "$pgbin/psql" -q -c "CREATE ROLE appsvc LOGIN" >/dev/null \
    || fail "database role"
runuser -u postgres -- "$pgbin/createdb" -O appsvc app || fail database
echo 'local   app   appsvc   peer' >> "$pg_hba"
systemctl reload "$pg" || fail "PostgreSQL (reload)"

# The app: a small server on 127.0.0.1:8080, and a nightly backup.
install -d /opt/app/public
printf '<p>app</p>\n' > /opt/app/public/index.html
cat > /opt/app/backup.sh <<SCRIPT
#!/bin/sh
set -eu
install -d -m 700 /var/backups/app
runuser -u postgres -- $pgbin/pg_dump app > /var/backups/app/app.sql
SCRIPT
chmod 755 /opt/app/backup.sh
cat > /etc/systemd/system/app.service <<'UNIT'
[Unit]
Description=The app
After=network.target

[Service]
User=appsvc
ExecStart=/usr/bin/python3 -m http.server 8080 --bind 127.0.0.1 --directory /opt/app/public
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/app-backup.service <<'UNIT'
[Unit]
Description=The app's backup

[Service]
Type=oneshot
ExecStart=/opt/app/backup.sh
UNIT
cat > /etc/systemd/system/app-backup.timer <<'UNIT'
[Unit]
Description=The app's nightly backup

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now app.service app-backup.timer >/dev/null 2>&1 || fail "app (start)"

# The site in front of it, and a PHP-FPM pool of its own.
cat > "$site" <<'SITE'
server {
    listen 80;
    server_name app.example;
    location / { proxy_pass http://127.0.0.1:8080; }
}
SITE
[ -d /etc/nginx/sites-enabled ] && ln -sf "$site" /etc/nginx/sites-enabled/app
{ nginx -t -q && systemctl reload nginx; } || fail site
cat > "$pool_dir/app.conf" <<POOL
[app]
user = appsvc
group = appsvc
listen = /run/php-app.sock
listen.owner = $web
listen.group = $web
pm = ondemand
pm.max_children = 2
POOL
fpm=$(systemctl list-unit-files 'php*-fpm.service' --no-legend | awk '{print $1; exit}')
fpm_bin=$(ls /usr/sbin/php-fpm* | head -1)
"$fpm_bin" -t >/dev/null 2>&1 || fail "PHP-FPM pool (its settings)"
# Reloading only signals the master: a bad pool would stop it with the reload still "done".
systemctl reload "$fpm" && sleep 2 && systemctl is-active --quiet "$fpm" || fail "PHP-FPM pool"

# The deploy tool's user: its key, and sudo to restart the app only.
useradd --create-home --shell /bin/bash --comment "Deploys" deploy || fail "deploy user"
install -d -m 700 -o deploy -g deploy /home/deploy/.ssh
printf '%s\n' '{deploy_key}' > /home/deploy/.ssh/authorized_keys
chown deploy:deploy /home/deploy/.ssh/authorized_keys
chmod 600 /home/deploy/.ssh/authorized_keys
echo 'deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app' > /etc/sudoers.d/deploy
chmod 440 /etc/sudoers.d/deploy
visudo -cf /etc/sudoers.d/deploy >/dev/null || fail "deploy user (sudo rule)"
echo "DEPLOY done"
"""


# --- Judging (no server needed; tests/test_deploy_day_proof.py) ----------------------------


@dataclass(frozen=True)
class Step:
    """One of the deploy's steps, as the findings it may cause. A finding is the step's when
    its check is one of `checks`, its variant one of `variants` (if any are given), and one of
    `markers` is in its text (if any are given); and every account it names is one the deploy
    made, and every path it names holds one of the markers. A finding about the deploy's user
    and someone else's is not the deploy's."""

    name: str
    checks: frozenset[str]
    markers: tuple[str, ...] = ()
    variants: frozenset[str] = frozenset()
    exact: bool = False  # every path it names is one of the markers, not one holding it
    title: str | None = None  # its title is this one


def _step(name: str, checks: set[str], markers=(), variants=(), exact=False, title=None) -> Step:
    return Step(name, frozenset(checks), tuple(markers), frozenset(variants), exact, title)


# The accounts the deploy made, and ops, who ran it (the reboot finding names it).
DEPLOY_ACCOUNTS = frozenset({"deploy", "appsvc", "postgres", "ops"})
CHAIN = "new-account-escalated-used"  # the chain a deploy user completes (new, sudo, login)
ACCOUNT_CHECKS = {"account.log_changes", "account.changes"}

STEPS = (
    _step("packages", {"software.packages"}),
    _step("patch", {"pam.changes"}, variants={"official_update"}),
    # Config and start-up files the distribution's own packages explain (#250).
    _step(
        "patch", {"pam.changes", "persistence.changes", "net.config"}, variants={"package_update"}
    ),  # fmt: skip
    _step(
        "packages", {"pam.changes", "persistence.changes", "net.config"}, variants={"package_new"}
    ),  # fmt: skip
    _step("reboot", {"system.reboot"}, variants={"operator"}),
    # The name servers the network gave at the reboot's boot (Rocky's NetworkManager rewrites
    # /etc/resolv.conf with them; Linode's set and order can change): the checker keeps it
    # medium, as a change of DNS servers is what a hijack makes (John, 2026-11-30), and a
    # person checks they are the provider's. The reboot is the deploy's step that explains it.
    _step(
        "reboot",
        {"net.config"},
        ("/etc/resolv.conf",),
        variants={"file"},
        exact=True,
        title="A network configuration file was changed",
    ),  # fmt: skip
    _step("vendor repository", {"software.repository"}, ("pgdg", "postgresql")),
    _step(
        "PostgreSQL",
        {*ACCOUNT_CHECKS, "net.listener", "files.unowned", "persistence.changes"},
        ("postgres", "pgsql", "5432"),
    ),
    # PGDG's own PAM service file, of only the system's stacks (#284's include_only).
    _step("PostgreSQL", {"pam.changes"}, ("/etc/pam.d/postgresql",), variants={"include_only"}),
    _step("service account", ACCOUNT_CHECKS, ("appsvc",)),
    _step(
        "app",
        {"persistence.changes", "files.unowned", "net.listener"},
        ("/etc/systemd/system/app", "app.service", "app-backup", "/opt/app", "8080"),
    ),
    _step("firewall", {"net.config"}, ("ufw", "firewalld", "443", "https")),
    _step(
        "site and pool",
        {"net.config", "persistence.changes", "files.web"},
        ("/etc/nginx", "/etc/php", "php-fpm.d", "pg_hba"),
    ),
    _step(
        "deploy user",
        {
            *ACCOUNT_CHECKS,
            "ssh.authorized_keys",
            "sudo.rules",
            "group.privileged",
            "ssh.login",
            "ssh.login_hours",
        },
        ("deploy",),
    ),  # fmt: skip
    # useradd --create-home copies /etc/skel: new start-up files in the new home.
    _step("deploy user's home", {"persistence.changes"}, ("/home/deploy/",)),
)


def _named(finding: dict[str, Any], kind: str) -> list[str]:
    return [
        e.split(":", 1)[1].lower()
        for e in finding.get("entities") or []
        if e.startswith(f"{kind}:")
    ]


def pgdg_seen(findings: list[dict[str, Any]]) -> bool:
    """Whether the deploy's vendor repository shows in these findings (a repository or key
    file named for PGDG)."""
    return any(
        f["check"] == "software.repository" and any("pgdg" in p for p in _named(f, "path"))
        for f in findings
    )


def step_of(finding: dict[str, Any], pgdg: bool = False) -> str | None:
    """The deploy step that explains a finding, or None. With `pgdg` (pgdg_seen of the same
    assessment), a key imported into rpm's database is PGDG's: rpm names it only by its id
    (`gpg-pubkey <id>`), and dnf imports it when the first PGDG package is installed."""
    if (
        pgdg
        and finding["check"] == "software.repository"
        and "package:gpg-pubkey" in (finding.get("entities") or [])
        and not _named(finding, "path")
    ):
        return "vendor repository"
    text = " ".join(
        [finding.get("title") or "", finding.get("summary") or "", *(finding.get("entities") or [])]
    ).lower()
    if not set(_named(finding, "account")) <= DEPLOY_ACCOUNTS:
        return None
    for step in STEPS:
        if finding["check"] not in step.checks:
            continue
        if step.variants and finding.get("variant") not in step.variants:
            continue
        if step.markers and not any(m in text for m in step.markers):
            continue
        if step.title is not None and finding.get("title") != step.title:
            continue
        if step.exact and not all(path in step.markers for path in _named(finding, "path")):
            continue
        if step.markers and not all(
            any(m in path for m in step.markers) for path in _named(finding, "path")
        ):
            continue
        return step.name
    return None


@dataclass
class Outcome:
    probability: float | None = None
    band: str | None = None
    counted: list[str] = field(default_factory=list)  # each contributor, and its step
    rules_used: list[str] = field(default_factory=list)  # notice rules that hid what counted
    findings_by_band: dict[str, int] = field(default_factory=dict)  # compromise, not hidden
    hidden: list[str] = field(default_factory=list)  # what each of them hid
    problems: list[str] = field(default_factory=list)


def _line(finding: dict[str, Any]) -> str:
    return f"{finding['band']} {finding['check']}: {finding['title']} — {finding['summary'][:90]}"


def _contributors(assessment: dict[str, Any]):
    """Each contributor as (its text, the deploy step explaining it or None, whether it is as
    strong as a medium finding or is a chain)."""
    findings = assessment["findings"]
    pgdg = pgdg_seen(findings)
    for c in assessment["score"].get("contributors") or []:
        if c.get("finding") is None:  # a chain's bonus
            chain = c.get("chain") or {}
            name = chain.get("chain") or c["check"].removeprefix("chain:")
            account = chain.get("account")
            step = "deploy user" if name == CHAIN and account == "deploy" else None
            yield c, f"chain {name} for {account}", step, True
        else:
            finding = findings[c["finding"]]
            strong = c["ratio"] >= BAND_RATIO["medium"]
            yield c, _line(finding), step_of(finding, pgdg), strong


def outcome(assessment: dict[str, Any]) -> Outcome:
    """The score, and each contributor with the deploy step that explains it."""
    score = assessment["score"]
    result = Outcome(score.get("probability"), score.get("band"))
    for f in assessment["findings"]:  # counted as the read-only proof counts them (calibrate.py)
        if not f.get("suppressed_by") and f.get("category") == COMPROMISE:
            result.findings_by_band[f["band"]] = result.findings_by_band.get(f["band"], 0) + 1
    for c, text, step, _ in _contributors(assessment):
        result.counted.append(f"{c['contribution']:+.2f}  {text}  [{step or 'NOT A DEPLOY STEP'}]")
    return result


def without_notice(assessment: dict[str, Any]) -> Outcome:
    """Decision 1: any score, if what drives it is the deploy: a contributor as strong as a
    medium finding, or a chain, that no step explains is a problem."""
    result = outcome(assessment)
    result.problems = [
        f"not a deploy step: {text}"
        for _, text, step, strong in _contributors(assessment)
        if step is None and strong
    ]
    return result


def with_notice(assessment: dict[str, Any], notice_ids: set[str]) -> Outcome:
    """Decision 2: Low, using at most RULE_LIMIT of the notice's rules. A rule is used when it
    hid a compromise finding that would otherwise have counted (not one an informational band,
    hygiene or a maintenance window already left out)."""
    result = outcome(assessment)
    hid: dict[str, list[str]] = {}
    for f in assessment["findings"]:
        by = f.get("suppressed_by") or {}
        if (
            str(by.get("layer", "")).startswith("host ")
            and by.get("rule") in notice_ids
            and f.get("category") == COMPROMISE
            and f.get("band") != "info"
        ):
            hid.setdefault(by["rule"], []).append(_line(f))
    result.rules_used = sorted(hid)
    result.hidden = [f"{rule}: {line}" for rule in result.rules_used for line in hid[rule]]
    if result.band != "Low":
        result.problems.append(f"with notice it reads {result.band} ({result.probability})")
    if len(hid) > RULE_LIMIT:
        result.problems.append(f"the notice needed {len(hid)} rules (limit {RULE_LIMIT})")
    return result


def after_baseline(assessment: dict[str, Any]) -> Outcome:
    """After the deploy's bundle is the baseline, with no notice: Low, and nothing the deploy
    did counts any more. (Nothing happens between the deploy's collection and this one, so
    "new" can't tell; what still counts can.)"""
    result = outcome(assessment)
    if result.band != "Low":
        result.problems.append(f"after the new baseline it reads {result.band}")
    result.problems += [
        f"still counts after the new baseline: {text}"
        for _, text, step, _ in _contributors(assessment)
        if step is not None
    ]
    return result


def merged_notice(layer: dict[str, Any], notice: dict[str, Any]) -> dict[str, Any]:
    """The host's own layer with the notice in it: a window over planned work lowers it only
    from the host's own file (#283), so an operator writes it there."""
    merged = dict(layer)
    for key in ("maintenance", "accounts", "rules"):
        if notice.get(key):
            merged[key] = [*(layer.get(key) or []), *notice[key]]
    return merged


def under_notice_layers(layers: list, notice: dict[str, Any], host: str) -> list:
    """A case's whitelist layers ([label, file, layer]) with the notice in its host layer."""
    label = f"host {host}"
    out, placed = [], False
    for entry in layers:
        if entry[0] == label:
            out.append([entry[0], entry[1], merged_notice(entry[2], notice)])
            placed = True
        else:
            out.append(entry)
    if not placed:
        out.append([label, f"hosts/{host}.yaml", merged_notice({}, notice)])
    return out


def notice_text(start: datetime, end: datetime) -> str:
    """The notice file with its window filled in."""
    return (
        NOTICE.read_text(encoding="utf-8")
        .replace("{start}", start.isoformat(timespec="seconds"))
        .replace("{end}", end.isoformat(timespec="seconds"))
    )


def notice_rules(text: str, work: Path) -> tuple[set[str], int]:
    """The notice's rule ids and how many windows it has, read as the tool reads a layer (so
    a rule that isn't narrow, or an invalid one, fails here)."""
    path = work / "deploy-notice.yaml"
    path.write_text(text, encoding="utf-8")
    layer = read_layer(path)
    for rule in layer.rules:
        # Decision 2: each rule names its subject, no glob wider than one directory.
        wide = [v for v in (rule.match.path, rule.match.exe) if v and "**" in v]
        if rule.broad or wide:
            raise ValueError(f"the notice may only use narrow rules ({rule.id})")
    return {r.id for r in [*layer.rules, *layer.accounts]}, len(layer.maintenance)


def steps_seen(assessment: dict[str, Any]) -> dict[str, list[str]]:
    """Each step's findings, for the plan's table of what the tool said."""
    seen: dict[str, list[str]] = {}
    pgdg = pgdg_seen(assessment["findings"])
    for f in assessment["findings"]:
        if f.get("category") == COMPROMISE:
            seen.setdefault(step_of(f, pgdg) or "not a deploy step", []).append(_line(f))
    return seen


@dataclass
class Result:
    distro: str
    passed: bool = False
    inconclusive: str | None = None
    patched: int | None = None
    steps: dict[str, list[str]] = field(default_factory=dict)
    without_notice: Outcome | None = None
    with_notice: Outcome | None = None
    after_baseline: Outcome | None = None
    error: str | None = None
    golden_error: str | None = None  # the case couldn't be written (it doesn't fail the proof)

    def problems(self) -> list[str]:
        return [
            p
            for o in (self.without_notice, self.with_notice, self.after_baseline)
            if o is not None
            for p in o.problems
        ]

    failures = problems  # what a second try mustn't replace

    def judge(self) -> None:
        if self.patched is not None and self.patched < MIN_PATCHED:
            self.inconclusive = (
                f"the patch step moved {self.patched} packages (under {MIN_PATCHED})"
            )
        complete = None not in (self.without_notice, self.with_notice, self.after_baseline)
        self.passed = complete and not self.error and not self.inconclusive and not self.problems()


# --- The run -------------------------------------------------------------------------------


def _connect(address: str, user: str, key, known: Path):
    return asyncssh.connect(
        address,
        username=user,
        client_keys=[key],
        known_hosts=str(known),
        agent_path=None,
        gss_host=None,
        config=None,
        connect_timeout=30,
        keepalive_interval=15,  # so a connection that's gone is noticed, in two minutes
        keepalive_count_max=8,
    )


async def _run(conn, command: str, what: str, **kwargs) -> str:
    done = await conn.run(command, timeout=2400, **kwargs)
    if done.exit_status != 0:
        said = [ln for ln in (done.stderr or "").splitlines() if ln.startswith("DEPLOY FAILED")]
        raise RuntimeError(f"{what} failed: {said or (done.stderr or done.stdout)[-500:]}")
    return done.stdout.strip()


async def _boot_id(address: str, key, known: Path) -> str:
    async with _connect(address, "ops", key, known) as conn:
        return await _run(conn, "cat /proc/sys/kernel/random/boot_id", "reading the boot id")


async def _reboot(address: str, key, known: Path) -> None:
    """Reboot as an operator does (`sudo systemctl reboot`), and wait for the new boot."""
    before = await _boot_id(address, key, known)
    said = "the connection dropped"
    try:
        async with _connect(address, "ops", key, known) as conn:
            done = await conn.run("sudo -n systemctl reboot", timeout=60)
            # Not raised on: a reboot that cuts its own session short may say anything.
            said = f"exit status {done.exit_status}: {(done.stderr or '').strip()[-300:]}"
    except (TimeoutError, OSError, asyncssh.Error):
        pass  # the connection drops as the server goes down
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        await asyncio.sleep(10)
        try:
            if await _boot_id(address, key, known) != before:
                return
        except (TimeoutError, OSError, asyncssh.Error, RuntimeError):
            continue
    raise TimeoutError(f"no new boot within 10 minutes of the reboot ({said})")


async def prove(
    api, distro: str, region: str, keep: bool, work: Path, golden_dir: Path | None = None
) -> Result:
    result = Result(distro)
    root_key = asyncssh.generate_private_key("ssh-ed25519")
    scanner_key = asyncssh.generate_private_key("ssh-ed25519")
    ops_key = asyncssh.generate_private_key("ssh-ed25519")
    deploy_key = asyncssh.generate_private_key("ssh-ed25519")
    scanner_key_file = work / f"{distro}-scanner"
    scanner_key.write_private_key(scanner_key_file)
    label = proof.run_label(distro)
    try:
        node = await proof._create_server(
            api, label, proof.IMAGES[distro], region, root_key.export_public_key().decode().strip()
        )
    except Exception as exc:
        result.error = f"could not create the server: {type(exc).__name__}: {exc}"
        return result
    print(f"{distro}: created {label} (id {node['id']})")
    try:
        deadline = time.monotonic() + 600
        while node["status"] != "running":
            if time.monotonic() > deadline:
                raise TimeoutError("server did not start within 10 minutes")
            await asyncio.sleep(5)
            node = await asyncio.to_thread(api.get, node["id"])
        address = node["ipv4"][0]
        known = work / f"{distro}-known_hosts"
        await proof.wait_for_ssh(
            Host(name=f"{distro}-root", address=address, user="root", sudo="root"),
            known,
            deadline,
        )
        async with _connect(address, "root", root_key, known) as conn:
            conn = proof.Answering(conn)
            controller = (await conn.run("echo $SSH_CLIENT", check=True, timeout=60)).stdout
            setup = proof.SETUP.replace("{controller}", controller.split()[0]).replace(
                "{scanner_key}", scanner_key.export_public_key().decode().strip()
            )
            await proof.set_up(conn, setup, distro)
            ops = OPS_SETUP.replace("{ops_key}", ops_key.export_public_key().decode().strip())
            await _run(conn, ops, "making ops")
            await _run(conn, DISABLE_UPDATES[distro], "turning automatic updates off")
            await _run(conn, NO_CONTAINERS, "removing the setup's containers")
            await _run(conn, PERSIST_AUDIT, "keeping the setup's audit rules")
        # ops has logged in before the deploy, as an administrator would have.
        await _boot_id(address, ops_key, known)

        home = work / f"{distro}-home"
        config, _ = initialise(home)
        scanner = Host(
            name=distro, address=address, user="scanner", auth="key",
            key_path=str(scanner_key_file), sudo="nopasswd",
        )  # fmt: skip
        store = Store(database_file(home))
        try:
            identity = load_identity(Path(config.identity_file))
            recipients = load_config(home).recipients
            layer = host_layer(home, distro)

            async def once() -> dict[str, Any]:
                return analyze(
                    store, distro, identity, recipients,
                    whitelist=whitelist_load(home, distro, None),
                    verifier=verifier_for(load_config(home).verify, home),
                )  # fmt: skip

            def offline() -> int:
                row = store.bundle(usable_bundles(store, distro)[-1]["id"])
                return (official_summary(load_official(store, row, identity)) or {}).get("offline")

            async def analysed() -> dict[str, Any]:
                return await proof.with_packages_reached(distro, once, offline)

            await detection.collect(home, config, scanner, known)
            await analysed()  # the baseline, every PAM module checked against its package
            print(f"{distro}: baseline collected; deploying")

            start = datetime.now(UTC) - MARGIN
            async with _connect(address, "ops", ops_key, known) as conn:
                counted = await _run(conn, PATCH_COUNT[distro], "counting updates")
                result.patched = patch_count(counted)
                deploy = DEPLOY.replace(
                    "{deploy_key}", deploy_key.export_public_key().decode().strip()
                )
                await _run(conn, RUN_DEPLOY, "the deploy", input=deploy)
            print(f"{distro}: deployed ({result.patched} packages patched); rebooting")
            await _reboot(address, ops_key, known)
            # The deploy tool: logs in as deploy and restarts the app, all its sudo allows.
            async with _connect(address, "deploy", deploy_key, known) as conn:
                await _run(conn, "sudo -n /usr/bin/systemctl restart app", "the deploy tool")
            end = datetime.now(UTC) + MARGIN

            await detection.collect(home, config, scanner, known)
            deployed = await analysed()
            result.steps = steps_seen(deployed)
            result.without_notice = without_notice(deployed)

            text = notice_text(start, end)
            ids, windows = notice_rules(text, work)
            if windows != 1:
                raise ValueError(f"the notice must have one window, not {windows}")
            own = layer.read_text(encoding="utf-8")
            merged = merged_notice(yaml.safe_load(own) or {}, yaml.safe_load(text))
            layer.write_text(yaml.safe_dump(merged, sort_keys=False), encoding="utf-8")
            try:
                result.with_notice = with_notice(await analysed(), ids)
            finally:
                layer.write_text(own, encoding="utf-8")  # the host's own rules, as they were

            bundle = usable_bundles(store, distro)[-1]["id"]
            # Before the accept: afterwards the bundle would be its own baseline.
            if golden_dir is not None:
                protect = [controller.split()[0], address, *node.get("ipv6", "").split("/")[:1]]
                try:
                    path = golden.export_case(
                        store, distro, identity, recipients, bundle, f"deploy-{distro}",
                        [p for p in protect if p], golden_dir,
                        layers=[[f"host {distro}", "tests/integration/deploy_day_proof.py",
                                 yaml.safe_load(layer.read_text(encoding="utf-8"))]],
                    )  # fmt: skip
                    print(f"{distro}: golden case {path}")
                except Exception as exc:  # noqa: BLE001 - a by-product, whatever stopped it
                    # The case is a by-product: the three judgements still run without it.
                    result.golden_error = str(exc)
                    print(f"{distro}: no golden case: {exc}")
            accept(store, distro, "The deploy, reviewed (deploy-day proof).", identity,
                   recipients, bundle)  # fmt: skip
            await detection.collect(home, config, scanner, known)
            result.after_baseline = after_baseline(await analysed())

        finally:
            store.close()
    except Exception as exc:
        result.error = proof.broke(exc)
        # As ops, since the deploy closes root's login; as root before ops is there.
        known = work / f"{distro}-known_hosts"
        if not await proof.last_state(distro, node, known, ops_key, "ops"):
            await proof.last_state(distro, node, known, root_key)
    finally:
        if keep:
            print(f"{distro}: --keep: leaving {label} running (id {node['id']})")
        else:
            try:
                await asyncio.to_thread(api.delete, node["id"])
                print(f"{distro}: deleted {label}")
            except Exception as exc:  # the end-of-run sweep tries again
                print(f"{distro}: could not delete {label}: {exc}")
    result.judge()
    return result


def report(results: list[Result]) -> bool:
    print()
    for r in results:
        verdict = "INCONCLUSIVE" if r.inconclusive else "PASS" if r.passed else "FAIL"
        print(f"=== {r.distro}: {verdict}  (patched {r.patched})")
        if r.error:
            print(f"  error: {r.error}")
        if r.golden_error:
            print(f"  no golden case: {r.golden_error}")
        if r.inconclusive:
            print(f"  inconclusive: {r.inconclusive}")
        for name, o in (
            ("without notice", r.without_notice),
            ("with notice", r.with_notice),
            ("after the new baseline", r.after_baseline),
        ):
            if o is None:
                continue
            print(f"  {name}: {o.band} ({o.probability})")
            if o.rules_used:
                print(f"    rules used ({len(o.rules_used)}): {', '.join(o.rules_used)}")
                for line in o.hidden:
                    print(f"      hid {line}")
            for line in o.counted:
                print(f"    {line}")
            for line in o.problems:
                print(f"    PROBLEM  {line}")
        if r.steps:
            print("  compromise findings by step (without notice):")
            for step, lines in r.steps.items():
                print(f"    {step}:")
                for line in lines:
                    print(f"      {line}")
    return all(r.passed for r in results)


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--distro", nargs="+", default=list(DISTROS), choices=DISTROS)
    parser.add_argument("--region", default="us-sea")
    parser.add_argument("--keep", action="store_true", help="don't delete the servers")
    parser.add_argument("--json", type=Path, help="also write the results here (calibrate.py)")
    parser.add_argument(
        "--golden", metavar="DIR", type=Path,
        help="also write each deploy's bundle as a golden case (tests/golden), addresses replaced",
    )  # fmt: skip
    args = parser.parse_args()
    proof._cancel_on_sigterm()
    return 0 if report(await proof.prove_all(prove, args, "cc-deploy-", args.golden)) else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    raise SystemExit(asyncio.run(main()))
