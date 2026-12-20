"""The measurement of plan first-check-false-alarms (decision 5): a first check
of a production web server, set up with the guided setup, must come out Low.

The case is built here, from the fresh Ubuntu 24.04 golden case (a throwaway
server's real first collection), with what made such a server's first check
Critical added to it: PHP-FPM with its JIT buffer, two Composer applications,
the account the setup made and an earlier attempt's removal, the tool's own
login seen through a router, and the operator's own history (a month of
logins, two at odd hours, and two mistyped sudo passwords). None of it comes
from a real server: the names, addresses and keys are made up or the
throwaway server's own."""

import copy
import gzip
import importlib.util
import json
import math
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from test_pack_mitigation import setting_items

from checker.events import Event, mark_own_session

HERE = Path(__file__).parent / "integration"
sys.path.insert(0, str(HERE))
if "golden" not in sys.modules:
    _spec = importlib.util.spec_from_file_location("golden", HERE / "golden.py")
    sys.modules["golden"] = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(sys.modules["golden"])
golden = sys.modules["golden"]

BASE = golden.CASES / "fresh-ubuntu24.04.json.gz"
OPERATOR = "operator1"
OPERATOR_FROM = "198.51.100.40"  # a documentation address
ROUTER_PORT = 61000  # the port the controller used, before its router changed it
PHP_INI = "/etc/php/8.4/fpm/php.ini"
FPM = "/usr/sbin/php-fpm8.4"
FPM_CONF = "/etc/php/8.4/fpm/php-fpm.conf"
APPS = ("/var/www/shop", "/var/www/blog")
SCRIPTS = (
    "doctrine/orm/bin/doctrine",
    "symfony/var-dumper/Resources/bin/var-dump-server",
    "nesbot/carbon/bin/carbon",
)


def base() -> dict:
    return json.loads(gzip.decompress(BASE.read_bytes()))


def at(moment: datetime) -> str:
    return moment.isoformat()


def event(kind: str, moment: datetime, program: str, line: str, **fields) -> dict:
    return {
        "also_in": [], "corrected": at(moment), "time": at(moment), "fields": fields,
        "line": line, "own_session": False, "program": program, "source": "auth_log",
        "type": kind,
    }  # fmt: skip


def own(events) -> set[tuple]:
    """The events marked as the tool's own, by when and what they logged."""
    return {(e.corrected, e.line) for e in events if e.own_session}


def tool_login_through_a_router(case: dict) -> tuple[set[tuple], set[tuple]]:
    """Forget which events the proof's own session marked, then mark them again
    the way the controller would when a router changed its source port: by the
    key, among every login added to the case. Returns what was marked before
    and after, which must be the same."""
    target = case["target"]
    events = [Event(**e) for e in case["events"][target]]
    before = own(events)
    login = next(e for e in events if e.own_session and e.type == "ssh.login.accepted")
    for e in events:
        e.own_session = False
    moment = datetime.fromisoformat(login.corrected)
    session = {
        "user": login.fields["user"],
        "started_at": at(moment - timedelta(seconds=2)),
        "first_data_at": at(moment + timedelta(seconds=1)),
        "ended_at": at(moment + timedelta(seconds=60)),
        "local_port": ROUTER_PORT,
        "local_address": "192.168.1.20",  # behind the router: private
        "client_key_fingerprint": login.fields["fingerprint"],
        "auth": "key",
        "command": "sudo -n -- /usr/bin/python3 -I -B -",
    }
    mark_own_session(events, session)
    case["events"][target] = [e.as_dict() for e in events]
    return before, own(events)


def no_package_installs(case: dict) -> None:
    """The proof installs packages a minute before collecting, so the logs it
    reads hold the accounts and groups their scripts made (postfix, ssl-cert and
    the like). A server up for a month made its own long before the logs it
    keeps. Only the proof's own accounts stay: the tool's, and proofuser (which
    the proofs' whitelist explains)."""
    target = case["target"]
    keep = {"scanner", "proofuser"}
    case["events"][target] = [
        e for e in case["events"][target]
        if e["type"] not in ("account.created", "group.created")
        or (e["fields"].get("user") or e["fields"].get("group")) in keep
    ]  # fmt: skip


def operator_history(case: dict) -> None:
    """A month of the operator's logins at their usual hours, two tonight at
    odd ones (the setup session), and two mistyped sudo passwords."""
    target = case["target"]
    collected = datetime.fromisoformat(case["started"][target])
    added = []
    for day in range(30, 2, -1):
        moment = (collected - timedelta(days=day)).replace(hour=17, minute=5 + day)
        added.append(login(moment, 40000 + day))
    for hours in (3, 1):  # 00:00-ish and 02:00-ish UTC on the night of the setup
        added.append(login(collected.replace(hour=0) + timedelta(hours=3 - hours), 50000 + hours))
    for day in (20, 9):
        moment = (collected - timedelta(days=day)).replace(hour=17, minute=40)
        added.append(event(
            "sudo.failed", moment, "sudo",
            f"pam_unix(sudo:auth): authentication failure; logname={OPERATOR} user={OPERATOR}",
            user=OPERATOR, runas="root",
        ))  # fmt: skip
    case["events"][target] = sorted(
        [*case["events"][target], *added], key=lambda e: e["corrected"] or ""
    )


def login(moment: datetime, port: int) -> dict:
    return event(
        "ssh.login.accepted", moment, "sshd",
        f"Accepted publickey for {OPERATOR} from {OPERATOR_FROM} port {port} ssh2",
        user=OPERATOR, address=OPERATOR_FROM, port=port, method="publickey",
        fingerprint="SHA256:operatorsownkeyoperatorsownkeyoperatorsown", key_type="ED25519",
        journal_comm="sshd", pid=port,
    )  # fmt: skip


def setup_accounts(case: dict) -> None:
    """The setup's account is the proof's own (made minutes before the first
    collection); an earlier attempt under another name went the day before."""
    target = case["target"]
    collected = datetime.fromisoformat(case["started"][target])
    case["scanner"], case["scanner_new"] = "scanner", True
    gone = event(
        "account.deleted", collected - timedelta(hours=7), "userdel",
        "delete user 'checker-try'", user="checker-try",
    )  # fmt: skip
    case["events"][target] = sorted(
        [*case["events"][target], gone], key=lambda e: e["corrected"] or ""
    )
    # The proofs' own whitelist explains the proof's setup; the rule for the
    # scanner account is what decision 3 now does, so it goes.
    for _, _, layer in case["whitelist"]:
        layer["rules"] = [r for r in layer["rules"] if r["id"] != "proof-scanner-account"]


def php_fpm(case: dict) -> None:
    """Ubuntu's PHP 8.4 FPM, opcache loaded and opcache.jit off, so its 64M
    JIT buffer is made: the master and three workers map it executable."""
    sections = case["snapshots"][case["target"]]["sections"]
    live = case["snapshots"][case["target"]]["live"]
    items, read = setting_items({
        PHP_INI: ["[PHP]", "engine = On", "[opcache]", "opcache.jit = off"],
        "/etc/php/8.4/fpm/conf.d/10-opcache.ini": ["zend_extension=opcache.so"],
        "/etc/php/8.4/fpm/pool.d/www.conf": ["[www]", "user = www-data"],
    })  # fmt: skip
    sections["php_settings"] = {"complete": True, "gaps": [], "items": items}
    sections["web_config"]["items"].update(read)
    started = case["started"][case["target"]]
    common = {"exe": FPM, "comm": "php-fpm8.4", "start_time": started,
              "suspicious_mappings": ["/dev/zero (deleted)"]}  # fmt: skip
    live["processes"].append({
        **common, "pid": 20100, "ppid": 1, "uids": [0, 0, 0, 0],
        "cmdline": f"php-fpm: master process ({FPM_CONF})",
    })  # fmt: skip
    for pid in (20101, 20102, 20103):
        live["processes"].append(
            {**common, "pid": pid, "ppid": 20100, "uids": [33] * 4, "cmdline": "php-fpm: pool www"}
        )


def composer_apps(case: dict) -> None:
    """Two applications set up with Composer months ago and updated weeks ago:
    their packages' scripts keep the packages' own, older dates. The update
    left autoload.php as it was (Composer rewrites it only when it changes)
    and wrote its record of the packages, installed.php, after them."""
    items = case["snapshots"][case["target"]]["sections"]["web_files"]["items"]
    collected = datetime.fromisoformat(case["started"][case["target"]])
    deployed = collected - timedelta(days=15)
    for app in APPS:
        items[f"{app}/vendor/autoload.php"] = {
            "place": "/var/www", "type": "-", "ctime": at(deployed - timedelta(days=60)),
        }  # fmt: skip
        items[f"{app}/vendor/composer/installed.php"] = {
            "place": "/var/www", "type": "-", "ctime": at(deployed + timedelta(seconds=20)),
        }  # fmt: skip
        for script in SCRIPTS:
            items[f"{app}/vendor/{script}"] = {
                "place": "/var/www", "type": "-", "kind": "script", "ctime": at(deployed),
                "changed_after_modified_seconds": 400 * 86400,
            }  # fmt: skip


def busy_web_server(case: dict) -> None:
    """eth0 has sent far more than it received, as a web server does."""
    for interface in case["snapshots"][case["target"]]["live"]["interfaces"]:
        if interface["name"] == "eth0":
            interface["rx_bytes"], interface["tx_bytes"] = 2 * 1024**3, 60 * 1024**3


def shaped() -> tuple[dict, set[int]]:
    case = copy.deepcopy(base())
    case["name"] = "first-check-shape"
    no_package_installs(case)
    operator_history(case)
    setup_accounts(case)
    php_fpm(case)
    composer_apps(case)
    busy_web_server(case)
    marked = tool_login_through_a_router(case)
    return case, marked


# The threat packs' exposure, which raises the prior: three short windows, already patched,
# as the server's first check had them: each pack's likelihood ratio by its share of the window
# (checker/packs/exposure.py, Exposure.log_ratio), shares as that report rounded them down.
EXPOSURES = ((3, 0.11), (2, 0.02), (5, 0.06))
RAISE = sum(share * math.log(ratio) for ratio, share in EXPOSURES)


def exposed_prior() -> float:
    odds = golden.PRIOR[0] / (1 - golden.PRIOR[0]) * math.exp(RAISE)
    return odds / (1 + odds)


def test_each_false_alarm_the_plan_fixed_is_information_and_the_rest_still_shows():
    case, _ = shaped()
    findings = golden.run_case(case)["findings"]

    def bands(check, needle=""):
        return sorted(f["band"] for f in findings if f["check"] == check and needle in f["summary"])

    # Each of the false alarms the plan fixed is information now.
    assert set(bands("process.injected", "php-fpm")) == {"info"}
    assert bands("account.log_changes", "scanner") == ["info"]
    assert set(bands("files.backdated", "/vendor/")) == {"info"}
    # What the operator did still shows, as it should.
    assert bands("account.log_changes", "checker-try") == ["low"]
    assert bands("ssh.login_hours", OPERATOR) == ["low"]
    assert bands("account.password", OPERATOR) == ["low"]
    assert bands("net.transfer", "eth0") == ["low"]


# The measurement (decision 5): with the four fixes in, this case was about 9.4% from the 2%
# prior alone and 11.5%, Elevated, with the exposures the server had: low findings of four
# checks, each ordinary, adding up. With the ceiling on weak findings together
# (plans/first-check-scoring-plan-2026-12-20.md) it is Low.
def test_a_first_check_shaped_like_a_production_web_server_comes_out_low(monkeypatch):
    case, _ = shaped()
    monkeypatch.setattr(golden, "PRIOR", (exposed_prior(), "golden, raised by exposure"))
    score = golden.run_case(case)["score"]
    assert score["band"] == "Low", json.dumps(score["contributors"], indent=1)
    # Its four lows meet the ceiling, over the prior as the exposure raised it.
    assert score["probability"] == pytest.approx(0.0716, abs=1e-3)
    assert {c["capped"] for c in score["contributors"]} <= {"weak", "family"}


def test_the_tool_s_own_login_is_found_by_its_key_through_the_router():
    _, (before, after) = shaped()
    assert after == before and any("Accepted publickey" in line for _, line in after)
